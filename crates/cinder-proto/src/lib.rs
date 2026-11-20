#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod addr;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod stream;

pub mod pb {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/hbb.rs"));
}

pub use addr::{AddrMangle, try_into_v4};
pub use codec::{BytesCodec, MAX_FRAME_LENGTH};
pub use crypto::{
    Encrypt, KX_PARAMS_DOMAIN, KX_VERSION_LATEST, KxTranscript, ServerKeyExchange,
    ed25519_sign_attached, ed25519_verify_attached, kx_version_for, sign_id_pk, verify_id_pk,
};
pub use error::ProtoError;
pub use stream::FramedStream;
