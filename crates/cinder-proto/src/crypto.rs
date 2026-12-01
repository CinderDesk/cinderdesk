use crate::ProtoError;
use crate::pb::{
    IdPk, KeyExchange, KxParams, Message as PeerMessage, PublicKey as PeerPublicKey,
    RendezvousMessage, SignedId, message as peer_message, rendezvous_message,
};
use blake2::Blake2bMac;
use blake2::digest::{Mac as _, consts::U32};
use bytes::{BufMut, Bytes, BytesMut};
use cinder_core::ServerKeys;
use crypto_box::aead::Aead as _;
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use crypto_secretbox::{
    Key as SecretBoxKey, KeyInit as _, Nonce as SecretBoxNonce, XSalsa20Poly1305,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use prost::Message as _;
use rand::RngCore as _;
use rand::rngs::OsRng;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

pub const KX_VERSION_LATEST: u32 = 1;
pub const KX_PARAMS_DOMAIN: &[u8] = b"rdkx-params";

const KX_SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const KX_SPLIT_INITIATOR: u8 = 1;
const KX_SPLIT_RESPONDER: u8 = 2;

const ED25519_SIGNATURE_BYTES: usize = 64;
const BOX_PUBLIC_KEY_BYTES: usize = 32;
const SECRETBOX_KEY_BYTES: usize = 32;
const SECRETBOX_NONCE_BYTES: usize = 24;

#[must_use]
pub const fn kx_version_for(advertised: u32) -> u32 {
    if advertised < KX_VERSION_LATEST {
        advertised
    } else {
        KX_VERSION_LATEST
    }
}

/// Libsodium-compatible attached Ed25519 signature (`signature[64] || message`).
#[must_use]
pub fn ed25519_sign_attached(msg: &[u8], sk: &SigningKey) -> Vec<u8> {
    let sig = sk.sign(msg);
    let mut out = Vec::with_capacity(ED25519_SIGNATURE_BYTES + msg.len());
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(msg);
    out
}

/// Verifies a libsodium-compatible attached Ed25519 signature and returns the inner message bytes.
pub fn ed25519_verify_attached(signed: &[u8], pk: &VerifyingKey) -> Result<Vec<u8>, ProtoError> {
    if signed.len() < ED25519_SIGNATURE_BYTES {
        return Err(ProtoError::SignatureMismatch);
    }
    let sig_bytes: [u8; ED25519_SIGNATURE_BYTES] = signed[..ED25519_SIGNATURE_BYTES]
        .try_into()
        .map_err(|_| ProtoError::SignatureMismatch)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = &signed[ED25519_SIGNATURE_BYTES..];
    pk.verify_strict(msg, &sig)
        .map_err(|_| ProtoError::SignatureMismatch)?;
    Ok(msg.to_vec())
}

/// Signs an `IdPk` protobuf with the server's Ed25519 key (exact `hbbs` `get_pk` format).
#[must_use]
pub fn sign_id_pk(peer_id: &str, peer_pk: &[u8], server_keys: &ServerKeys) -> Vec<u8> {
    let id_pk = IdPk {
        id: peer_id.to_owned(),
        pk: Bytes::copy_from_slice(peer_pk),
        dtls_fingerprint: String::new(),
        kx_version: 0,
    };
    let encoded = id_pk.encode_to_vec();
    ed25519_sign_attached(&encoded, server_keys.signing_key())
}

/// Verifies a signed `IdPk` blob against the server's public key.
pub fn verify_id_pk(signed: &[u8], server_pk: &VerifyingKey) -> Result<IdPk, ProtoError> {
    let inner = ed25519_verify_attached(signed, server_pk)?;
    IdPk::decode(inner.as_slice()).map_err(ProtoError::from)
}

/// Handshake transcript mixed into v1 directional subkeys (`hbb_common::tcp::KxTranscript`).
#[derive(Debug, Clone, Copy)]
pub struct KxTranscript<'a> {
    pub initiator_pk: &'a [u8],
    pub responder_pk: &'a [u8],
    pub advertised: u32,
    pub picked: u32,
}

/// Wire-compatible RustDesk stream encryption (`hbb_common::tcp::Encrypt`),
/// supporting both v0 (single symmetric key, RustDesk 1.4.1) and v1 (BLAKE2b-256 split directional
/// subkeys bound to handshake transcript, RustDesk 1.5.0+).
#[derive(Clone)]
pub struct Encrypt {
    send_key: Zeroizing<[u8; SECRETBOX_KEY_BYTES]>,
    send_seq: u64,
    recv_seq: u64,
    recv_key: Option<Zeroizing<[u8; SECRETBOX_KEY_BYTES]>>,
}

impl std::fmt::Debug for Encrypt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Encrypt")
            .field("send_seq", &self.send_seq)
            .field("recv_seq", &self.recv_seq)
            .field("split", &self.recv_key.is_some())
            .finish()
    }
}

impl Encrypt {
    #[must_use]
    pub fn new_v0(key: [u8; SECRETBOX_KEY_BYTES]) -> Self {
        Self {
            send_key: Zeroizing::new(key),
            send_seq: 0,
            recv_seq: 0,
            recv_key: None,
        }
    }

    pub fn new_v1_split(
        key: [u8; SECRETBOX_KEY_BYTES],
        is_initiator: bool,
        transcript: &KxTranscript<'_>,
    ) -> Result<Self, ProtoError> {
        let initiator = derive_subkey(&key, KX_SPLIT_INITIATOR, transcript)?;
        let responder = derive_subkey(&key, KX_SPLIT_RESPONDER, transcript)?;
        if is_initiator {
            Ok(Self {
                send_key: initiator,
                send_seq: 0,
                recv_seq: 0,
                recv_key: Some(responder),
            })
        } else {
            Ok(Self {
                send_key: responder,
                send_seq: 0,
                recv_seq: 0,
                recv_key: Some(initiator),
            })
        }
    }

    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or(ProtoError::EncryptionFailed)?;
        let nonce = seq_nonce(self.send_seq);
        let cipher = XSalsa20Poly1305::new(SecretBoxKey::from_slice(&*self.send_key));
        cipher
            .encrypt(SecretBoxNonce::from_slice(&nonce), plaintext)
            .map_err(|_| ProtoError::EncryptionFailed)
    }

    pub fn decrypt_frame_in_place(&mut self, bytes: &mut BytesMut) -> Result<(), ProtoError> {
        // Matches upstream `hbb_common::tcp::Encrypt::dec`: 0- or 1-byte heartbeat frames
        // bypass decryption and do not advance the receive sequence counter.
        if bytes.len() <= 1 {
            return Ok(());
        }
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or(ProtoError::DecryptionFailed)?;
        let nonce = seq_nonce(self.recv_seq);
        let key_ref = self.recv_key.as_ref().unwrap_or(&self.send_key);
        let cipher = XSalsa20Poly1305::new(SecretBoxKey::from_slice(&**key_ref));
        let plaintext = cipher
            .decrypt(SecretBoxNonce::from_slice(&nonce), bytes.as_ref())
            .map_err(|_| ProtoError::DecryptionFailed)?;
        bytes.clear();
        bytes.put_slice(&plaintext);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn debug_keys(&self) -> ([u8; 32], Option<[u8; 32]>) {
        (*self.send_key, self.recv_key.as_ref().map(|k| **k))
    }
}

fn seq_nonce(seqnum: u64) -> [u8; SECRETBOX_NONCE_BYTES] {
    let mut nonce = [0u8; SECRETBOX_NONCE_BYTES];
    nonce[..8].copy_from_slice(&seqnum.to_le_bytes());
    nonce
}

fn derive_subkey(
    key: &[u8; SECRETBOX_KEY_BYTES],
    direction: u8,
    transcript: &KxTranscript<'_>,
) -> Result<Zeroizing<[u8; SECRETBOX_KEY_BYTES]>, ProtoError> {
    if transcript.initiator_pk.len() != BOX_PUBLIC_KEY_BYTES {
        return Err(ProtoError::InvalidPublicKeyLength(
            transcript.initiator_pk.len(),
        ));
    }
    if transcript.responder_pk.len() != BOX_PUBLIC_KEY_BYTES {
        return Err(ProtoError::InvalidPublicKeyLength(
            transcript.responder_pk.len(),
        ));
    }
    let mut mac = <Blake2bMac<U32> as blake2::digest::Mac>::new_from_slice(key)
        .map_err(|_| ProtoError::KeyExchange("blake2b init failed".to_owned()))?;
    mac.update(KX_SPLIT_CONTEXT);
    mac.update(&[direction]);
    mac.update(&transcript.advertised.to_le_bytes());
    mac.update(&transcript.picked.to_le_bytes());
    mac.update(transcript.initiator_pk);
    mac.update(transcript.responder_pk);
    let digest = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; SECRETBOX_KEY_BYTES]);
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Server-side ephemeral state for a TCP `:21116` `KeyExchange` handshake.
///
/// Advertises `KX_VERSION_LATEST = 1` with Bit 255 set on the signed ephemeral X25519
/// public key and a domain-separated Ed25519 signature over `KxParams`, remaining
/// seamlessly compatible with both RustDesk `1.4.1` (v0) and `1.5.0+` (v1) clients.
pub struct ServerKeyExchange {
    ephemeral_sk: BoxSecretKey,
    advertised_pk: [u8; BOX_PUBLIC_KEY_BYTES],
    advertised_version: u32,
}

impl ServerKeyExchange {
    /// Starts a new server-initiated key exchange and builds the outbound `RendezvousMessage`.
    #[must_use]
    pub fn start(server_keys: &ServerKeys) -> (Self, RendezvousMessage) {
        Self::start_with_version(server_keys, KX_VERSION_LATEST)
    }

    /// Starts a key exchange advertising a specific version (`0` = legacy v0, `1` = signed v1).
    #[must_use]
    pub fn start_with_version(
        server_keys: &ServerKeys,
        advertised_version: u32,
    ) -> (Self, RendezvousMessage) {
        let ephemeral_sk = BoxSecretKey::generate(&mut OsRng);
        let mut advertised_pk = *ephemeral_sk.public_key().as_bytes();
        let signed_params = if advertised_version > 0 {
            // Bit 255 marks a server that signs `KxParams` (X25519 ignores bit 255).
            advertised_pk[31] |= 0x80;
            let params = KxParams {
                pk: Bytes::copy_from_slice(&advertised_pk),
                version: advertised_version,
            };
            let mut payload = Vec::with_capacity(KX_PARAMS_DOMAIN.len() + params.encoded_len());
            payload.extend_from_slice(KX_PARAMS_DOMAIN);
            payload.extend_from_slice(&params.encode_to_vec());
            Bytes::from(ed25519_sign_attached(&payload, server_keys.signing_key()))
        } else {
            advertised_pk[31] &= 0x7F;
            Bytes::new()
        };

        let signed_pk = Bytes::from(ed25519_sign_attached(
            &advertised_pk,
            server_keys.signing_key(),
        ));
        let msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::KeyExchange(KeyExchange {
                keys: vec![signed_pk],
                version: advertised_version,
                signed_params,
            })),
        };
        (
            Self {
                ephemeral_sk,
                advertised_pk,
                advertised_version,
            },
            msg,
        )
    }

    /// Completes the handshake upon receiving the client's `KeyExchange` response.
    pub fn finish(&self, client_kx: &KeyExchange) -> Result<(Encrypt, u32), ProtoError> {
        if client_kx.keys.len() != 2 {
            return Err(ProtoError::KeyExchange(format!(
                "expected 2 keys in client KeyExchange, got {}",
                client_kx.keys.len()
            )));
        }
        let client_pk_bytes: [u8; BOX_PUBLIC_KEY_BYTES] = client_kx.keys[0]
            .as_ref()
            .try_into()
            .map_err(|_| ProtoError::InvalidPublicKeyLength(client_kx.keys[0].len()))?;
        let sealed_sym_key = client_kx.keys[1].as_ref();

        let their_pk = BoxPublicKey::from(client_pk_bytes);
        let salsa_box = SalsaBox::new(&their_pk, &self.ephemeral_sk);
        let zero_nonce = crypto_box::Nonce::from([0u8; 24]);
        let sym_vec = Zeroizing::new(
            salsa_box
                .decrypt(&zero_nonce, sealed_sym_key)
                .map_err(|_| ProtoError::KeyExchange("box decryption failed".to_owned()))?,
        );
        let sym_key: [u8; SECRETBOX_KEY_BYTES] = sym_vec
            .as_slice()
            .try_into()
            .map_err(|_| ProtoError::InvalidSymmetricKeyLength(sym_vec.len()))?;

        let picked = client_kx.version;
        if picked > self.advertised_version {
            return Err(ProtoError::KeyExchange(format!(
                "client picked version {picked} above advertised {}",
                self.advertised_version
            )));
        }

        let encrypt = if picked == 0 {
            Encrypt::new_v0(sym_key)
        } else {
            let transcript = KxTranscript {
                initiator_pk: &client_pk_bytes,
                responder_pk: &self.advertised_pk,
                advertised: self.advertised_version,
                picked,
            };
            Encrypt::new_v1_split(sym_key, false, &transcript)?
        };
        Ok((encrypt, picked))
    }
}

/// Client-side helper mirroring official RustDesk `1.4.1` (v0) and `1.5.0+` (v1) `secure_tcp`
/// for golden-vector verification and integration tests.
pub fn client_respond_key_exchange(
    server_kx: &KeyExchange,
    server_pk: &VerifyingKey,
    client_max_version: u32,
) -> Result<(RendezvousMessage, Encrypt, u32), ProtoError> {
    if server_kx.keys.len() != 1 {
        return Err(ProtoError::KeyExchange(
            "expected 1 key in server KeyExchange".to_owned(),
        ));
    }
    let their_pk_vec = ed25519_verify_attached(&server_kx.keys[0], server_pk)?;
    let their_pk_bytes: [u8; BOX_PUBLIC_KEY_BYTES] = their_pk_vec
        .as_slice()
        .try_into()
        .map_err(|_| ProtoError::InvalidPublicKeyLength(their_pk_vec.len()))?;

    // RustDesk 1.5.0+ verifies signed_params whenever bit 255 is set or signed_params is present.
    if client_max_version >= 1
        && (their_pk_bytes[31] & 0x80 != 0 || !server_kx.signed_params.is_empty())
    {
        let verified = ed25519_verify_attached(&server_kx.signed_params, server_pk)?;
        let raw_params = verified
            .strip_prefix(KX_PARAMS_DOMAIN)
            .ok_or_else(|| ProtoError::KeyExchange("missing KX_PARAMS_DOMAIN prefix".to_owned()))?;
        let params = KxParams::decode(raw_params)?;
        if params.pk.as_ref() != their_pk_bytes.as_slice() || params.version != server_kx.version {
            return Err(ProtoError::KeyExchange(
                "KxParams mismatch with KeyExchange".to_owned(),
            ));
        }
    }

    let our_sk = BoxSecretKey::generate(&mut OsRng);
    let our_pk = *our_sk.public_key().as_bytes();
    let mut sym_key = [0u8; SECRETBOX_KEY_BYTES];
    OsRng.fill_bytes(&mut sym_key);

    let salsa_box = SalsaBox::new(&BoxPublicKey::from(their_pk_bytes), &our_sk);
    let zero_nonce = crypto_box::Nonce::from([0u8; 24]);
    let sealed = salsa_box
        .encrypt(&zero_nonce, sym_key.as_slice())
        .map_err(|_| ProtoError::EncryptionFailed)?;

    let picked = server_kx.version.min(client_max_version);
    let reply = RendezvousMessage {
        union: Some(rendezvous_message::Union::KeyExchange(KeyExchange {
            keys: vec![Bytes::copy_from_slice(&our_pk), Bytes::from(sealed)],
            version: picked,
            signed_params: Bytes::new(),
        })),
    };

    let encrypt = if picked == 0 {
        Encrypt::new_v0(sym_key)
    } else {
        let transcript = KxTranscript {
            initiator_pk: &our_pk,
            responder_pk: &their_pk_bytes,
            advertised: server_kx.version,
            picked,
        };
        Encrypt::new_v1_split(sym_key, true, &transcript)?
    };
    Ok((reply, encrypt, picked))
}

/// Computes the official RustDesk peer authentication password digest:
/// `SHA256(SHA256(password || salt) || challenge)`.
///
/// Note: when waiting for manual host approval without submitting a password, official RustDesk
/// sends a **zero-length** `LoginRequest.password` rather than hashing an empty string.
#[must_use]
pub fn compute_login_password_hash(password: &str, salt: &str, challenge: &str) -> [u8; 32] {
    let mut inner = Sha256::new();
    inner.update(password.as_bytes());
    inner.update(salt.as_bytes());
    let first = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(first);
    outer.update(challenge.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Controlled-peer (host) ephemeral state for the end-to-end `SignedId` -> `PublicKey` handshake
/// in `message.proto` (compatible with both RustDesk `1.4.1` v0 and `1.5.0+` v1).
pub struct PeerSessionResponder {
    ephemeral_sk: BoxSecretKey,
    ephemeral_pk: [u8; BOX_PUBLIC_KEY_BYTES],
    advertised_version: u32,
}

impl PeerSessionResponder {
    #[must_use]
    pub fn start(
        host_peer_id: &str,
        host_signing_key: &SigningKey,
        advertised_version: u32,
    ) -> (Self, PeerMessage) {
        let ephemeral_sk = BoxSecretKey::generate(&mut OsRng);
        let ephemeral_pk = *ephemeral_sk.public_key().as_bytes();
        let id_pk = IdPk {
            id: host_peer_id.to_owned(),
            pk: Bytes::copy_from_slice(&ephemeral_pk),
            dtls_fingerprint: String::new(),
            kx_version: advertised_version,
        };
        let signed = ed25519_sign_attached(&id_pk.encode_to_vec(), host_signing_key);
        let msg = PeerMessage {
            union: Some(peer_message::Union::SignedId(SignedId {
                id: Bytes::from(signed),
            })),
        };
        (
            Self {
                ephemeral_sk,
                ephemeral_pk,
                advertised_version,
            },
            msg,
        )
    }

    pub fn finish(&self, client_pk: &PeerPublicKey) -> Result<(Encrypt, u32), ProtoError> {
        let initiator_pk: [u8; BOX_PUBLIC_KEY_BYTES] = client_pk
            .asymmetric_value
            .as_ref()
            .try_into()
            .map_err(|_| ProtoError::InvalidPublicKeyLength(client_pk.asymmetric_value.len()))?;
        let salsa_box = SalsaBox::new(&BoxPublicKey::from(initiator_pk), &self.ephemeral_sk);
        let zero_nonce = crypto_box::Nonce::from([0u8; 24]);
        let sym_vec = Zeroizing::new(
            salsa_box
                .decrypt(&zero_nonce, client_pk.symmetric_value.as_ref())
                .map_err(|_| ProtoError::KeyExchange("peer box decryption failed".to_owned()))?,
        );
        let sym_key: [u8; SECRETBOX_KEY_BYTES] = sym_vec
            .as_slice()
            .try_into()
            .map_err(|_| ProtoError::InvalidSymmetricKeyLength(sym_vec.len()))?;

        let picked = client_pk.kx_version;
        if picked > self.advertised_version {
            return Err(ProtoError::KeyExchange(format!(
                "peer client picked kx_version {picked} above advertised {}",
                self.advertised_version
            )));
        }
        let enc = if picked == 0 {
            Encrypt::new_v0(sym_key)
        } else {
            let transcript = KxTranscript {
                initiator_pk: &initiator_pk,
                responder_pk: &self.ephemeral_pk,
                advertised: self.advertised_version,
                picked,
            };
            Encrypt::new_v1_split(sym_key, false, &transcript)?
        };
        Ok((enc, picked))
    }
}

/// Controller-side (browser/client) verification of `SignedId` and generation of `PublicKey`.
///
/// Strictly verifies BOTH the Ed25519 signature under `expected_host_pk` AND that the signed
/// inner `IdPk.id` matches `expected_peer_id` before emitting any key material or credentials (R15).
pub fn peer_respond_signed_id(
    signed_id: &SignedId,
    expected_peer_id: &str,
    expected_host_pk: &VerifyingKey,
    client_max_version: u32,
) -> Result<(PeerMessage, Encrypt, u32), ProtoError> {
    let id_pk = verify_id_pk(&signed_id.id, expected_host_pk)?;
    if id_pk.id != expected_peer_id {
        return Err(ProtoError::KeyExchange(format!(
            "SignedId peer mismatch: expected '{expected_peer_id}', got '{}'",
            id_pk.id
        )));
    }
    let responder_pk: [u8; BOX_PUBLIC_KEY_BYTES] = id_pk
        .pk
        .as_ref()
        .try_into()
        .map_err(|_| ProtoError::InvalidPublicKeyLength(id_pk.pk.len()))?;

    let our_sk = BoxSecretKey::generate(&mut OsRng);
    let our_pk = *our_sk.public_key().as_bytes();
    let mut sym_key = [0u8; SECRETBOX_KEY_BYTES];
    OsRng.fill_bytes(&mut sym_key);

    let salsa_box = SalsaBox::new(&BoxPublicKey::from(responder_pk), &our_sk);
    let zero_nonce = crypto_box::Nonce::from([0u8; 24]);
    let sealed = salsa_box
        .encrypt(&zero_nonce, sym_key.as_slice())
        .map_err(|_| ProtoError::EncryptionFailed)?;

    let picked = id_pk.kx_version.min(client_max_version);
    let reply = PeerMessage {
        union: Some(peer_message::Union::PublicKey(PeerPublicKey {
            asymmetric_value: Bytes::copy_from_slice(&our_pk),
            symmetric_value: Bytes::from(sealed),
            kx_version: picked,
        })),
    };
    let enc = if picked == 0 {
        Encrypt::new_v0(sym_key)
    } else {
        let transcript = KxTranscript {
            initiator_pk: &our_pk,
            responder_pk: &responder_pk,
            advertised: id_pk.kx_version,
            picked,
        };
        Encrypt::new_v1_split(sym_key, true, &transcript)?
    };
    Ok((reply, enc, picked))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Verifies exact bit-for-bit compatibility against the pinned upstream
    /// `hbb_common/src/tcp.rs::tests::test_wire_vectors` golden vectors (commit 229b9045).
    #[test]
    fn upstream_hbb_common_wire_vectors_match_bit_for_bit() {
        let key = [0x11u8; 32];
        let mut enc_v0 = Encrypt::new_v0(key);
        let sealed = enc_v0.encrypt_frame(b"hello").unwrap();
        assert_eq!(hex(&sealed), "3b768f827fdcc4af555b9e42533be6611e2c333481");

        let mut t = KxTranscript {
            initiator_pk: &[0x22u8; 32],
            responder_pk: &[0x33u8; 32],
            advertised: 1,
            picked: 1,
        };
        let split = Encrypt::new_v1_split(key, true, &t).unwrap();
        let (send, recv) = split.debug_keys();
        assert_eq!(
            hex(&send),
            "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf"
        );
        assert_eq!(
            hex(&recv.unwrap()),
            "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36"
        );

        t.advertised = 3;
        let split2 = Encrypt::new_v1_split(key, true, &t).unwrap();
        let (send2, recv2) = split2.debug_keys();
        assert_eq!(
            hex(&send2),
            "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a"
        );
        assert_eq!(
            hex(&recv2.unwrap()),
            "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756"
        );
    }

    #[test]
    fn server_v1_handshake_interoperates_with_both_1_4_1_and_1_5_0_clients() {
        let server_keys = ServerKeys::generate();

        for (client_max_ver, expected_picked) in [(0u32, 0u32), (1u32, 1u32)] {
            let (server_kx_state, server_msg) = ServerKeyExchange::start(&server_keys);
            let Some(rendezvous_message::Union::KeyExchange(server_kx)) = server_msg.union else {
                panic!("expected KeyExchange");
            };

            let (client_reply, mut client_enc, client_picked) = client_respond_key_exchange(
                &server_kx,
                &server_keys.verifying_key(),
                client_max_ver,
            )
            .unwrap();
            assert_eq!(client_picked, expected_picked);

            let Some(rendezvous_message::Union::KeyExchange(client_kx)) = client_reply.union else {
                panic!("expected client KeyExchange");
            };
            let (mut server_enc, server_picked) = server_kx_state.finish(&client_kx).unwrap();
            assert_eq!(server_picked, expected_picked);

            // Bidirectional encrypted exchange
            let c2s = client_enc.encrypt_frame(b"ping-from-client").unwrap();
            let mut c2s_buf = BytesMut::from(&c2s[..]);
            server_enc.decrypt_frame_in_place(&mut c2s_buf).unwrap();
            assert_eq!(&c2s_buf[..], b"ping-from-client");

            let s2c = server_enc.encrypt_frame(b"pong-from-server").unwrap();
            let mut s2c_buf = BytesMut::from(&s2c[..]);
            client_enc.decrypt_frame_in_place(&mut s2c_buf).unwrap();
            assert_eq!(&s2c_buf[..], b"pong-from-server");

            // Empty heartbeat frame does not desync sequence numbers
            let mut empty = BytesMut::new();
            server_enc.decrypt_frame_in_place(&mut empty).unwrap();
            let c2s_2 = client_enc.encrypt_frame(b"after-heartbeat").unwrap();
            let mut c2s_2_buf = BytesMut::from(&c2s_2[..]);
            server_enc.decrypt_frame_in_place(&mut c2s_2_buf).unwrap();
            assert_eq!(&c2s_2_buf[..], b"after-heartbeat");
        }
    }

    #[test]
    fn id_pk_sign_and_verify_roundtrip() {
        let server_keys = ServerKeys::generate();
        let peer_pk = [0x42u8; 32];
        let signed = sign_id_pk("123456789", &peer_pk, &server_keys);
        let verified = verify_id_pk(&signed, &server_keys.verifying_key()).unwrap();
        assert_eq!(verified.id, "123456789");
        assert_eq!(verified.pk.as_ref(), &peer_pk);
    }

    #[test]
    fn peer_session_signed_id_roundtrip_v0_and_v1_and_rejects_id_mismatch() {
        let host_keys = ServerKeys::generate();

        for (host_ver, client_ver, expected_picked) in [(0u32, 1u32, 0u32), (1u32, 1u32, 1u32)] {
            let (responder, signed_msg) =
                PeerSessionResponder::start("200000001", host_keys.signing_key(), host_ver);
            let Some(peer_message::Union::SignedId(signed_id)) = signed_msg.union else {
                panic!("expected SignedId");
            };

            // R15: Valid signature with mismatched inner ID MUST fail closed.
            let mismatch = peer_respond_signed_id(
                &signed_id,
                "999999999",
                &host_keys.verifying_key(),
                client_ver,
            );
            assert!(mismatch.is_err());

            // Valid target ID succeeds and negotiates expected v0/v1 cipher.
            let (pub_msg, mut cli_enc, cli_picked) = peer_respond_signed_id(
                &signed_id,
                "200000001",
                &host_keys.verifying_key(),
                client_ver,
            )
            .unwrap();
            assert_eq!(cli_picked, expected_picked);

            let Some(peer_message::Union::PublicKey(pub_key)) = pub_msg.union else {
                panic!("expected PublicKey");
            };
            let (mut host_enc, host_picked) = responder.finish(&pub_key).unwrap();
            assert_eq!(host_picked, expected_picked);

            // Encrypted Hash -> LoginRequest roundtrip with password digest
            let digest = compute_login_password_hash("s3cr3t!", "salt-1", "chal-1");
            assert_eq!(
                hex(&digest),
                "7bb0a30015a35a8c98cc2992cda8e9df7e5579a81f6d00b5cda5d4449e153ecf"
            );
            let wire_hash = host_enc.encrypt_frame(b"hash-frame").unwrap();
            let mut buf = BytesMut::from(&wire_hash[..]);
            cli_enc.decrypt_frame_in_place(&mut buf).unwrap();
            assert_eq!(&buf[..], b"hash-frame");

            let wire_login = cli_enc.encrypt_frame(&digest).unwrap();
            let mut lbuf = BytesMut::from(&wire_login[..]);
            host_enc.decrypt_frame_in_place(&mut lbuf).unwrap();
            assert_eq!(&lbuf[..], &digest);
        }
    }

    /// Deterministic Rust -> TypeScript cross-language wire vector lock (P3-3 §3.3.2).
    /// Any drift in `web/src/webclient/{proto,crypto}.ts` fails the matching TS test immediately.
    #[test]
    fn rust_to_ts_cross_language_golden_vectors() {
        use crate::pb::{
            Clipboard, ClipboardFormat, ControlKey, EncodedVideoFrame, EncodedVideoFrames, Hash,
            KeyEvent, KeyboardMode, MouseEvent, MultiClipboards, PermissionInfo, RelayResponse,
            RequestRelay, SwitchDisplay, TestDelay, VideoFrame, misc, permission_info,
            relay_response, video_frame,
        };

        let server_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let server_pk = server_sk.verifying_key();
        let host_sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let host_pk = host_sk.verifying_key();
        assert_eq!(
            hex(server_pk.as_bytes()),
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
        );
        assert_eq!(
            hex(host_pk.as_bytes()),
            "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"
        );

        // Deterministic Server KeyExchange v1 with bit 255 set + signed_params
        let srv_eph_sk = BoxSecretKey::from([0x11u8; 32]);
        let mut srv_adv_pk = *srv_eph_sk.public_key().as_bytes();
        srv_adv_pk[31] |= 0x80;
        let params = KxParams {
            pk: Bytes::copy_from_slice(&srv_adv_pk),
            version: 1,
        };
        let mut params_payload = Vec::from(KX_PARAMS_DOMAIN);
        params_payload.extend_from_slice(&params.encode_to_vec());
        let signed_params = Bytes::from(ed25519_sign_attached(&params_payload, &server_sk));
        let signed_pk = Bytes::from(ed25519_sign_attached(&srv_adv_pk, &server_sk));
        let srv_kx_msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::KeyExchange(KeyExchange {
                keys: vec![signed_pk],
                version: 1,
                signed_params,
            })),
        };

        // Deterministic Host SignedId v1
        let host_eph_sk = BoxSecretKey::from([0x22u8; 32]);
        let host_eph_pk = *host_eph_sk.public_key().as_bytes();
        let host_id_pk = IdPk {
            id: "185669937".to_owned(),
            pk: Bytes::copy_from_slice(&host_eph_pk),
            dtls_fingerprint: String::new(),
            kx_version: 1,
        };
        let host_signed_id = PeerMessage {
            union: Some(peer_message::Union::SignedId(SignedId {
                id: Bytes::from(ed25519_sign_attached(&host_id_pk.encode_to_vec(), &host_sk)),
            })),
        };

        // Signed RelayResponse Pk(IdPk) from server
        let server_signed_host_pk = ed25519_sign_attached(
            &IdPk {
                id: "185669937".to_owned(),
                pk: Bytes::copy_from_slice(host_pk.as_bytes()),
                dtls_fingerprint: String::new(),
                kx_version: 0,
            }
            .encode_to_vec(),
            &server_sk,
        );
        let relay_resp = RendezvousMessage {
            union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                uuid: String::new(),
                relay_server: "127.0.0.1:21117".to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Pk(Bytes::from(
                    server_signed_host_pk,
                ))),
                ..Default::default()
            })),
        };

        let req_relay = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "185669937".to_owned(),
                uuid: "01950000-0000-7000-8000-000000000001".to_owned(),
                secure: true,
                conn_type: 0,
                token: "wc-tok-abc".to_owned(),
                ..Default::default()
            })),
        };

        let mouse = PeerMessage {
            union: Some(peer_message::Union::MouseEvent(MouseEvent {
                mask: (1 << 3) | 1,
                x: -120,
                y: 450,
                modifiers: vec![ControlKey::Control as i32, ControlKey::Shift as i32],
            })),
        };
        let key = PeerMessage {
            union: Some(peer_message::Union::KeyEvent(KeyEvent {
                down: true,
                press: false,
                union: Some(crate::pb::key_event::Union::Unicode('A' as u32)),
                modifiers: vec![ControlKey::Shift as i32],
                mode: KeyboardMode::Translate as i32,
            })),
        };
        let vframe = PeerMessage {
            union: Some(peer_message::Union::VideoFrame(VideoFrame {
                union: Some(video_frame::Union::H264s(EncodedVideoFrames {
                    frames: vec![EncodedVideoFrame {
                        data: Bytes::from_static(&[0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]),
                        key: true,
                        pts: 12345,
                    }],
                })),
                display: 2,
            })),
        };
        let multi_clip = PeerMessage {
            union: Some(peer_message::Union::MultiClipboards(MultiClipboards {
                clipboards: vec![
                    Clipboard {
                        compress: false,
                        content: Bytes::from_static(b"<b>ignored</b>"),
                        format: ClipboardFormat::Html as i32,
                        ..Default::default()
                    },
                    Clipboard {
                        compress: false,
                        content: Bytes::from_static("你好 CinderDesk".as_bytes()),
                        format: ClipboardFormat::Text as i32,
                        ..Default::default()
                    },
                ],
            })),
        };
        let misc_sw = PeerMessage {
            union: Some(peer_message::Union::Misc(crate::pb::Misc {
                union: Some(misc::Union::SwitchDisplay(SwitchDisplay {
                    display: 1,
                    x: -1920,
                    y: 0,
                    width: 1920,
                    height: 1080,
                    cursor_embedded: true,
                    ..Default::default()
                })),
            })),
        };
        let misc_perm = PeerMessage {
            union: Some(peer_message::Union::Misc(crate::pb::Misc {
                union: Some(misc::Union::PermissionInfo(PermissionInfo {
                    permission: permission_info::Permission::Clipboard as i32,
                    enabled: false,
                })),
            })),
        };
        let td = PeerMessage {
            union: Some(peer_message::Union::TestDelay(TestDelay {
                time: 1_764_460_000_123,
                from_client: true,
                last_delay: 14,
                target_bitrate: 0,
            })),
        };
        let hash_msg = PeerMessage {
            union: Some(peer_message::Union::Hash(Hash {
                salt: "salt-1".to_owned(),
                challenge: "chal-1".to_owned(),
            })),
        };

        // Round-trip sanity inside Rust
        assert_eq!(
            RendezvousMessage::decode(srv_kx_msg.encode_to_vec().as_slice()).unwrap(),
            srv_kx_msg
        );
        assert_eq!(
            RendezvousMessage::decode(relay_resp.encode_to_vec().as_slice()).unwrap(),
            relay_resp
        );
        assert_eq!(
            RendezvousMessage::decode(req_relay.encode_to_vec().as_slice()).unwrap(),
            req_relay
        );
        for m in [
            &host_signed_id,
            &mouse,
            &key,
            &vframe,
            &multi_clip,
            &misc_sw,
            &misc_perm,
            &td,
            &hash_msg,
        ] {
            assert_eq!(
                PeerMessage::decode(m.encode_to_vec().as_slice()).unwrap(),
                *m
            );
        }

        if std::env::var("PRINT_TS_VECTORS").is_ok() {
            println!("SERVER_PK={}", hex(server_pk.as_bytes()));
            println!("HOST_PK={}", hex(host_pk.as_bytes()));
            println!("SRV_KX_V1={}", hex(&srv_kx_msg.encode_to_vec()));
            println!("RELAY_RESP={}", hex(&relay_resp.encode_to_vec()));
            println!("REQ_RELAY={}", hex(&req_relay.encode_to_vec()));
            println!("HOST_SIGNED_ID={}", hex(&host_signed_id.encode_to_vec()));
            println!("MOUSE={}", hex(&mouse.encode_to_vec()));
            println!("KEY={}", hex(&key.encode_to_vec()));
            println!("VFRAME={}", hex(&vframe.encode_to_vec()));
            println!("MULTI_CLIP={}", hex(&multi_clip.encode_to_vec()));
            println!("MISC_SW={}", hex(&misc_sw.encode_to_vec()));
            println!("MISC_PERM={}", hex(&misc_perm.encode_to_vec()));
            println!("TEST_DELAY={}", hex(&td.encode_to_vec()));
            println!("HASH_MSG={}", hex(&hash_msg.encode_to_vec()));
        }
    }
}
