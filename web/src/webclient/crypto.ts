/**
 * Browser-side RustDesk cryptographic primitives (v0 legacy 1.4.1 & v1 BLAKE2b-256 split subkeys
 * 1.5.0+), matching `crates/cinder-proto/src/crypto.rs` bit-for-bit.
 *
 * Strictly confined to the lazy-loaded `web/src/webclient/` subtree.
 */

import { blake2b } from "@noble/hashes/blake2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import nacl from "tweetnacl";
import {
  type IdPk,
  type KeyExchange,
  type PeerMessage,
  type RendezvousMessage,
  type SignedId,
  decodeIdPk,
  decodeKxParams,
} from "./proto";

export const KX_VERSION_LATEST = 1;

const textEncoder = new TextEncoder();
const KX_PARAMS_DOMAIN = textEncoder.encode("rdkx-params");
const KX_SPLIT_CONTEXT = textEncoder.encode("rdkx-spl");
const KX_SPLIT_INITIATOR = 1;
const KX_SPLIT_RESPONDER = 2;

const ED25519_SIG_BYTES = 64;
const KEY_BYTES = 32;
const NONCE_BYTES = 24;
const ZERO_NONCE = new Uint8Array(NONCE_BYTES);

export interface KxTranscript {
  initiatorPk: Uint8Array;
  responderPk: Uint8Array;
  advertised: number;
  picked: number;
}

export function decodeBase64(b64: string): Uint8Array {
  const cleaned = b64.trim();
  const bin = atob(cleaned);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function encodeBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function toLocalU8(bytes: ArrayBufferView): Uint8Array {
  return bytes instanceof Uint8Array
    ? bytes
    : new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

export function zeroize(bytes: Uint8Array | null | undefined): void {
  if (!bytes) return;
  bytes.fill(0);
}

/**
 * Verifies a libsodium-compatible attached Ed25519 signature (`sig[64] || msg`) and returns
 * the verified inner message bytes, or throws on signature failure.
 */
export function ed25519VerifyAttached(
  signed: Uint8Array,
  publicKey: Uint8Array,
): Uint8Array {
  const s = toLocalU8(signed);
  const pk = toLocalU8(publicKey);
  if (pk.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid Ed25519 public key length: ${pk.byteLength}`);
  }
  if (s.byteLength < ED25519_SIG_BYTES) {
    throw new Error("Signed payload shorter than 64-byte Ed25519 signature");
  }
  const opened = nacl.sign.open(s, pk);
  if (!opened) {
    throw new Error("Ed25519 signature verification failed");
  }
  return opened;
}

export function verifyIdPk(signed: Uint8Array, publicKey: Uint8Array): IdPk {
  const inner = ed25519VerifyAttached(signed, publicKey);
  return decodeIdPk(inner);
}

function seqNonce(seq: bigint): Uint8Array {
  const nonce = new Uint8Array(NONCE_BYTES);
  const dv = new DataView(nonce.buffer);
  dv.setBigUint64(0, BigInt.asUintN(64, seq), true);
  return nonce;
}

export function deriveV1Subkey(
  masterSymKey: Uint8Array,
  direction: number,
  transcript: KxTranscript,
): Uint8Array {
  if (masterSymKey.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid symmetric key length: ${masterSymKey.byteLength}`);
  }
  if (transcript.initiatorPk.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid initiator pk length: ${transcript.initiatorPk.byteLength}`);
  }
  if (transcript.responderPk.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid responder pk length: ${transcript.responderPk.byteLength}`);
  }

  // Context (8) + dir (1) + advertised_le (4) + picked_le (4) + initiator_pk (32) + responder_pk (32) = 81 bytes
  const input = new Uint8Array(81);
  let off = 0;
  input.set(KX_SPLIT_CONTEXT, off);
  off += KX_SPLIT_CONTEXT.byteLength;
  input[off++] = direction & 0xff;
  const dv = new DataView(input.buffer);
  dv.setUint32(off, transcript.advertised >>> 0, true);
  off += 4;
  dv.setUint32(off, transcript.picked >>> 0, true);
  off += 4;
  input.set(transcript.initiatorPk, off);
  off += KEY_BYTES;
  input.set(transcript.responderPk, off);

  return blake2b(input, { dkLen: KEY_BYTES, key: masterSymKey });
}

/**
 * Bidirectional XSalsa20-Poly1305 frame cipher compatible with RustDesk `hbb_common::tcp::Encrypt`.
 * - v0: single shared key for both directions (RustDesk 1.4.1)
 * - v1: BLAKE2b-256 split directional subkeys bound to handshake transcript (RustDesk 1.5.0+)
 * - 0- or 1-byte heartbeat frames pass through unencrypted without advancing `recvSeq`.
 */
export class StreamCipher {
  private sendKey: Uint8Array;
  private recvKey: Uint8Array | null;
  private sendSeq = 0n;
  private recvSeq = 0n;

  private constructor(sendKey: Uint8Array, recvKey: Uint8Array | null) {
    this.sendKey = sendKey;
    this.recvKey = recvKey;
  }

  static newV0(symKey: Uint8Array): StreamCipher {
    if (symKey.byteLength !== KEY_BYTES) {
      throw new Error(`Invalid v0 symmetric key length: ${symKey.byteLength}`);
    }
    return new StreamCipher(symKey.slice(), null);
  }

  static newV1Split(
    symKey: Uint8Array,
    isInitiator: boolean,
    transcript: KxTranscript,
  ): StreamCipher {
    const initiatorKey = deriveV1Subkey(symKey, KX_SPLIT_INITIATOR, transcript);
    const responderKey = deriveV1Subkey(symKey, KX_SPLIT_RESPONDER, transcript);
    if (isInitiator) {
      return new StreamCipher(initiatorKey, responderKey);
    }
    return new StreamCipher(responderKey, initiatorKey);
  }

  encryptFrame(plaintext: Uint8Array): Uint8Array {
    this.sendSeq = BigInt.asUintN(64, this.sendSeq + 1n);
    const nonce = seqNonce(this.sendSeq);
    return nacl.secretbox(toLocalU8(plaintext), nonce, toLocalU8(this.sendKey));
  }

  decryptFrame(ciphertext: Uint8Array): Uint8Array {
    const ct = toLocalU8(ciphertext);
    if (ct.byteLength <= 1) {
      return ct;
    }
    this.recvSeq = BigInt.asUintN(64, this.recvSeq + 1n);
    const nonce = seqNonce(this.recvSeq);
    const key = toLocalU8(this.recvKey ?? this.sendKey);
    const opened = nacl.secretbox.open(ct, nonce, key);
    if (!opened) {
      throw new Error("Encrypted frame authentication failed");
    }
    return opened;
  }

  /** Test/diagnostic accessor for key derivation verification. */
  debugKeys(): { sendKey: Uint8Array; recvKey: Uint8Array | null } {
    return {
      sendKey: this.sendKey.slice(),
      recvKey: this.recvKey ? this.recvKey.slice() : null,
    };
  }

  zeroize(): void {
    zeroize(this.sendKey);
    zeroize(this.recvKey);
  }
}

/**
 * Leg A (Browser -> CinderDesk `/ws/id` Signaling Server):
 * Verifies server's Ed25519-signed ephemeral X25519 key AND bit-255 `signed_params`
 * (`rdkx-params` domain-separated `KxParams`), seals a fresh symmetric key, and returns the
 * outbound `RendezvousMessage(KeyExchange)` + active `StreamCipher`.
 */
export function respondServerKeyExchange(
  serverKx: KeyExchange,
  serverEd25519Pk: Uint8Array,
  clientMaxVersion = KX_VERSION_LATEST,
  deterministic?: { ephemeralSk: Uint8Array; symKey: Uint8Array },
): {
  reply: RendezvousMessage;
  cipher: StreamCipher;
  negotiatedVersion: number;
} {
  if (serverKx.keys.length !== 1) {
    throw new Error(`Expected 1 key in server KeyExchange, got ${serverKx.keys.length}`);
  }
  const theirPk = ed25519VerifyAttached(serverKx.keys[0]!, serverEd25519Pk);
  if (theirPk.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid server ephemeral X25519 public key length: ${theirPk.byteLength}`);
  }

  const bit255Set = (theirPk[31]! & 0x80) !== 0;
  if (clientMaxVersion >= 1 && (bit255Set || serverKx.signedParams.byteLength > 0)) {
    const verifiedParams = ed25519VerifyAttached(serverKx.signedParams, serverEd25519Pk);
    if (
      verifiedParams.byteLength < KX_PARAMS_DOMAIN.byteLength ||
      !bytesEqual(
        verifiedParams.subarray(0, KX_PARAMS_DOMAIN.byteLength),
        KX_PARAMS_DOMAIN,
      )
    ) {
      throw new Error("Server KxParams missing rdkx-params domain prefix");
    }
    const params = decodeKxParams(verifiedParams.subarray(KX_PARAMS_DOMAIN.byteLength));
    if (!bytesEqual(params.pk, theirPk) || params.version !== serverKx.version) {
      throw new Error("Server KxParams mismatch with KeyExchange");
    }
  }

  const pair = deterministic
    ? nacl.box.keyPair.fromSecretKey(deterministic.ephemeralSk)
    : nacl.box.keyPair();
  const symKey = deterministic ? deterministic.symKey.slice() : nacl.randomBytes(KEY_BYTES);

  try {
    const sealed = nacl.box(
      toLocalU8(symKey),
      ZERO_NONCE,
      toLocalU8(theirPk),
      toLocalU8(pair.secretKey),
    );
    const picked = Math.min(serverKx.version, clientMaxVersion);
    const reply: RendezvousMessage = {
      type: "key_exchange",
      value: {
        keys: [pair.publicKey, sealed],
        version: picked,
        signedParams: new Uint8Array(0),
      },
    };
    const cipher =
      picked === 0
        ? StreamCipher.newV0(symKey)
        : StreamCipher.newV1Split(symKey, true, {
            initiatorPk: pair.publicKey,
            responderPk: theirPk,
            advertised: serverKx.version,
            picked,
          });
    return { reply, cipher, negotiatedVersion: picked };
  } finally {
    zeroize(pair.secretKey);
    zeroize(symKey);
  }
}

/**
 * Leg B (Browser -> Controlled RustDesk Host over `/ws/relay`):
 * Verifies the host's `SignedId` Ed25519 signature against `expectedHostPk` AND strictly
 * checks `IdPk.id === expectedPeerId` (R15 zero-TOFU anchor) before sealing the session key.
 */
export function respondPeerSignedId(
  signedId: SignedId,
  expectedPeerId: string,
  expectedHostPk: Uint8Array,
  clientMaxVersion = KX_VERSION_LATEST,
  deterministic?: { ephemeralSk: Uint8Array; symKey: Uint8Array },
): {
  reply: PeerMessage;
  cipher: StreamCipher;
  negotiatedVersion: number;
} {
  const idPk = verifyIdPk(signedId.id, expectedHostPk);
  if (idPk.id !== expectedPeerId) {
    throw new Error(
      `Host identity mismatch: expected peer '${expectedPeerId}', got '${idPk.id}'`,
    );
  }
  if (idPk.pk.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid host ephemeral X25519 public key length: ${idPk.pk.byteLength}`);
  }

  const pair = deterministic
    ? nacl.box.keyPair.fromSecretKey(deterministic.ephemeralSk)
    : nacl.box.keyPair();
  const symKey = deterministic ? deterministic.symKey.slice() : nacl.randomBytes(KEY_BYTES);

  try {
    const sealed = nacl.box(
      toLocalU8(symKey),
      ZERO_NONCE,
      toLocalU8(idPk.pk),
      toLocalU8(pair.secretKey),
    );
    const picked = Math.min(idPk.kxVersion, clientMaxVersion);
    const reply: PeerMessage = {
      type: "public_key",
      value: {
        asymmetricValue: pair.publicKey,
        symmetricValue: sealed,
        kxVersion: picked,
      },
    };
    const cipher =
      picked === 0
        ? StreamCipher.newV0(symKey)
        : StreamCipher.newV1Split(symKey, true, {
            initiatorPk: pair.publicKey,
            responderPk: idPk.pk,
            advertised: idPk.kxVersion,
            picked,
          });
    return { reply, cipher, negotiatedVersion: picked };
  } finally {
    zeroize(pair.secretKey);
    zeroize(symKey);
  }
}

/**
 * WebRTC DataChannel peer identity verification (`v1.1.0`):
 * - Verifies `SignedId` Ed25519 signature against `expectedHostPk`
 * - Verifies `IdPk.id === expectedPeerId`
 * - **Fail-closed DTLS pinning**: verifies `IdPk.dtlsFingerprint` is non-empty and matches
 *   `expectedRemoteDtlsFingerprint` (extracted from the remote SDP answer's `a=fingerprint:`)
 * - Replies with a `PublicKey` message (`kxVersion: 0`); no application-layer NaCl `StreamCipher`
 *   is installed because WebRTC DTLS encrypts the entire DataChannel (matching official RustDesk
 *   `client.rs:1706-1731`).
 */
export function respondWebRtcPeerSignedId(
  signedId: SignedId,
  expectedPeerId: string,
  expectedHostPk: Uint8Array,
  expectedRemoteDtlsFingerprint: string,
  deterministic?: { ephemeralSk: Uint8Array; symKey: Uint8Array },
): {
  reply: PeerMessage;
  dtlsFingerprint: string;
} {
  const expectedFp = expectedRemoteDtlsFingerprint.trim().toLowerCase();
  if (!expectedFp) {
    throw new Error("Missing remote WebRTC DTLS fingerprint anchor");
  }
  const idPk = verifyIdPk(signedId.id, expectedHostPk);
  if (idPk.id !== expectedPeerId) {
    throw new Error(
      `Host identity mismatch: expected peer '${expectedPeerId}', got '${idPk.id}'`,
    );
  }
  const signedFp = idPk.dtlsFingerprint.trim().toLowerCase();
  if (!signedFp || signedFp !== expectedFp) {
    throw new Error(
      "WebRTC DTLS fingerprint mismatch: remote host identity is not bound to this DTLS channel",
    );
  }
  if (idPk.pk.byteLength !== KEY_BYTES) {
    throw new Error(`Invalid host ephemeral X25519 public key length: ${idPk.pk.byteLength}`);
  }

  const pair = deterministic
    ? nacl.box.keyPair.fromSecretKey(deterministic.ephemeralSk)
    : nacl.box.keyPair();
  const symKey = deterministic ? deterministic.symKey.slice() : nacl.randomBytes(KEY_BYTES);

  try {
    const sealed = nacl.box(
      toLocalU8(symKey),
      ZERO_NONCE,
      toLocalU8(idPk.pk),
      toLocalU8(pair.secretKey),
    );
    const reply: PeerMessage = {
      type: "public_key",
      value: {
        asymmetricValue: pair.publicKey,
        symmetricValue: sealed,
        kxVersion: 0,
      },
    };
    return { reply, dtlsFingerprint: idPk.dtlsFingerprint };
  } finally {
    zeroize(pair.secretKey);
    zeroize(symKey);
  }
}

/**
 * Official RustDesk peer login password digest: `SHA256(SHA256(password || salt) || challenge)`.
 * Note: For manual host approval without a password, callers must send a 0-byte `Uint8Array(0)`
 * rather than calling this function on an empty string.
 */
export function computeLoginPasswordHash(
  password: string,
  salt: string,
  challenge: string,
): Uint8Array {
  const pwBytes = textEncoder.encode(password);
  const saltBytes = textEncoder.encode(salt);
  const chalBytes = textEncoder.encode(challenge);

  const innerInput = new Uint8Array(pwBytes.byteLength + saltBytes.byteLength);
  innerInput.set(pwBytes, 0);
  innerInput.set(saltBytes, pwBytes.byteLength);
  const first = sha256(innerInput);
  zeroize(innerInput);
  zeroize(pwBytes);

  const outerInput = new Uint8Array(first.byteLength + chalBytes.byteLength);
  outerInput.set(first, 0);
  outerInput.set(chalBytes, first.byteLength);
  const digest = sha256(outerInput);
  zeroize(outerInput);
  zeroize(first);

  return digest;
}
