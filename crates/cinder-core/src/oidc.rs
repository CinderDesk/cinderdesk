use crate::CoreError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use ring::digest;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

pub const OIDC_CLOCK_SKEW_SECS: i64 = 60;
pub const OIDC_RECENT_AUTH_MAX_SECS: i64 = 10 * 60;

/// Generates a high-entropy PKCE verifier (43 URL-safe base64 chars = 256 bits).
#[must_use]
pub fn generate_pkce_verifier() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Computes RFC 7636 PKCE `S256` challenge: `BASE64URL_NO_PAD(SHA256(ASCII(verifier)))`.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let hash = digest::digest(&digest::SHA256, verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IdTokenValidationParams<'a> {
    pub expected_issuer: &'a str,
    pub expected_client_id: &'a str,
    pub expected_nonce: &'a str,
    pub now_unix_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub preferred_username: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdTokenError {
    Malformed(String),
    UnsupportedAlgorithm(String),
    UnknownKid(Option<String>),
    InvalidSignature,
    InvalidClaim(String),
}

impl std::fmt::Display for IdTokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(msg) => write!(f, "malformed ID token: {msg}"),
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported ID token algorithm '{alg}'")
            }
            Self::UnknownKid(kid) => write!(
                f,
                "no matching JWK found for kid '{}'",
                kid.as_deref().unwrap_or("<none>")
            ),
            Self::InvalidSignature => write!(f, "ID token signature verification failed"),
            Self::InvalidClaim(msg) => write!(f, "invalid ID token claim: {msg}"),
        }
    }
}

impl std::error::Error for IdTokenError {}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct RawIdTokenClaims {
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    aud: Option<AudClaim>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

/// Verifies an OIDC ID Token using strictly allowlisted asymmetric JWS algorithms
/// (`RS256`, `ES256`, `EdDSA`) against `jwks`, enforcing `iss`, `sub`, `aud` (+ `azp` for
/// multi-audience tokens), `exp`, `iat`, optional `nbf` (≤ 60s skew), and `nonce`.
pub fn verify_id_token(
    id_token: &str,
    jwks: &JwkSet,
    params: &IdTokenValidationParams<'_>,
) -> Result<VerifiedIdTokenClaims, IdTokenError> {
    let mut parts = id_token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(IdTokenError::Malformed("missing header".to_owned()));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(IdTokenError::Malformed("missing payload".to_owned()));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(IdTokenError::Malformed("missing signature".to_owned()));
    };
    if parts.next().is_some() {
        return Err(IdTokenError::Malformed(
            "unexpected extra JWT segments".to_owned(),
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| IdTokenError::Malformed(format!("invalid header base64url: {e}")))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| IdTokenError::Malformed(format!("invalid header JSON: {e}")))?;

    if !matches!(header.alg.as_str(), "RS256" | "ES256" | "EdDSA") {
        return Err(IdTokenError::UnsupportedAlgorithm(header.alg));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| IdTokenError::Malformed(format!("invalid signature base64url: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| {
            if let Some(ref key_use) = k.key_use
                && key_use != "sig"
            {
                return false;
            }
            if let Some(ref k_alg) = k.alg
                && k_alg != &header.alg
            {
                return false;
            }
            if let Some(ref want_kid) = header.kid {
                k.kid.as_deref() == Some(want_kid.as_str())
            } else {
                true
            }
        })
        .collect();

    if candidates.is_empty() {
        return Err(IdTokenError::UnknownKid(header.kid));
    }

    let mut verified_sig = false;
    for jwk in candidates {
        if verify_jws_signature(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes) {
            verified_sig = true;
            break;
        }
    }
    if !verified_sig {
        return Err(IdTokenError::InvalidSignature);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| IdTokenError::Malformed(format!("invalid payload base64url: {e}")))?;
    let claims: RawIdTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| IdTokenError::Malformed(format!("invalid payload JSON: {e}")))?;

    let iss = claims
        .iss
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IdTokenError::InvalidClaim("missing iss".to_owned()))?;
    if iss != params.expected_issuer {
        return Err(IdTokenError::InvalidClaim(format!(
            "issuer mismatch: expected '{}', got '{iss}'",
            params.expected_issuer
        )));
    }

    // F02: Preserve the exact signed `sub` claim without trimming whitespace so distinct
    // issuer subjects cannot collapse onto the same local account.
    let sub = claims
        .sub
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IdTokenError::InvalidClaim("missing sub".to_owned()))?;
    if sub.len() > 512 {
        return Err(IdTokenError::InvalidClaim(
            "sub exceeds maximum supported length".to_owned(),
        ));
    }

    match claims.aud {
        Some(AudClaim::One(ref single)) => {
            if single != params.expected_client_id {
                return Err(IdTokenError::InvalidClaim("aud mismatch".to_owned()));
            }
            if let Some(ref azp) = claims.azp
                && azp != params.expected_client_id
            {
                return Err(IdTokenError::InvalidClaim("azp mismatch".to_owned()));
            }
        }
        Some(AudClaim::Many(ref many)) => {
            if !many.iter().any(|a| a == params.expected_client_id) {
                return Err(IdTokenError::InvalidClaim(
                    "client_id not present in aud array".to_owned(),
                ));
            }
            if many.len() > 1 {
                let azp = claims.azp.as_deref().ok_or_else(|| {
                    IdTokenError::InvalidClaim(
                        "multi-audience ID token missing required azp claim".to_owned(),
                    )
                })?;
                if azp != params.expected_client_id {
                    return Err(IdTokenError::InvalidClaim("azp mismatch".to_owned()));
                }
            }
        }
        None => return Err(IdTokenError::InvalidClaim("missing aud".to_owned())),
    }

    let exp = claims
        .exp
        .ok_or_else(|| IdTokenError::InvalidClaim("missing exp".to_owned()))?;
    if params.now_unix_secs > exp.saturating_add(OIDC_CLOCK_SKEW_SECS) {
        return Err(IdTokenError::InvalidClaim("ID token expired".to_owned()));
    }

    let iat = claims
        .iat
        .ok_or_else(|| IdTokenError::InvalidClaim("missing iat".to_owned()))?;
    if iat > params.now_unix_secs.saturating_add(OIDC_CLOCK_SKEW_SECS) {
        return Err(IdTokenError::InvalidClaim(
            "ID token iat is too far in the future".to_owned(),
        ));
    }

    if let Some(nbf) = claims.nbf
        && nbf > params.now_unix_secs.saturating_add(OIDC_CLOCK_SKEW_SECS)
    {
        return Err(IdTokenError::InvalidClaim(
            "ID token not yet valid (nbf)".to_owned(),
        ));
    }

    let nonce = claims
        .nonce
        .ok_or_else(|| IdTokenError::InvalidClaim("missing nonce".to_owned()))?;
    if !ct_eq(nonce.as_bytes(), params.expected_nonce.as_bytes()) {
        return Err(IdTokenError::InvalidClaim("nonce mismatch".to_owned()));
    }

    // Strict boolean check: only literal JSON `true` counts as verified email.
    let email_verified = claims
        .email_verified
        .as_ref()
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    Ok(VerifiedIdTokenClaims {
        iss,
        sub,
        email: claims
            .email
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        email_verified,
        preferred_username: claims
            .preferred_username
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        name: claims
            .name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
    })
}

fn verify_jws_signature(alg: &str, jwk: &Jwk, message: &[u8], signature: &[u8]) -> bool {
    match alg {
        "RS256" => {
            if jwk.kty != "RSA" {
                return false;
            }
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                return false;
            };
            let key = RsaPublicKeyComponents { n, e };
            key.verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok()
        }
        "ES256" => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64))
            else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed);
            key.verify(message, signature).is_ok()
        }
        "EdDSA" => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return false;
            }
            let Some(x_b64) = jwk.x.as_deref() else {
                return false;
            };
            let Ok(x) = URL_SAFE_NO_PAD.decode(x_b64) else {
                return false;
            };
            if x.len() != 32 {
                return false;
            }
            let key = UnparsedPublicKey::new(&ED25519, x);
            key.verify(message, signature).is_ok()
        }
        _ => false,
    }
}

/// Validates that an outbound OIDC endpoint URL strictly uses `https://` with a valid host,
/// no embedded credentials, and no fragment.
pub fn validate_oidc_https_url(raw: &str, field: &str) -> Result<Url, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Validation(format!("{field} must not be empty")));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| CoreError::Validation(format!("invalid URL for {field}: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(CoreError::Validation(format!(
            "{field} must use https:// (got '{}')",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::Validation(format!(
            "{field} must not contain embedded credentials"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(CoreError::Validation(format!(
            "{field} must not contain a URL fragment"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(CoreError::Validation(format!(
            "{field} must contain a valid hostname"
        )));
    }
    Ok(parsed)
}

/// Returns `true` if `host` is explicitly listed in `CINDER_OIDC_ALLOW_PRIVATE_HOSTS`.
#[must_use]
pub fn is_private_host_allowlisted(host: &str, allowlist: &[String]) -> bool {
    let norm = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    allowlist.iter().any(|entry| {
        let e = entry
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        !e.is_empty() && e == norm
    })
}

/// Returns `true` if an IP address is private, loopback, link-local, cloud-metadata, multicast,
/// unspecified, or otherwise non-globally-routable (SSRF protection).
#[must_use]
pub fn is_forbidden_oidc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (Carrier-Grade NAT / Tailscale / shared space)
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved / future use)
        || o[0] >= 240
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    // Block all IPv4-mapped IPv6 (`::ffff:0:0/96`) in OIDC outbound SSRF checks — legitimate
    // public AAAA records never use `::ffff:0:0/96`, and blocking the entire prefix closes
    // parser/dual-stack SSRF bypasses.
    if ip.to_ipv4_mapped().is_some() {
        return true;
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // IPv4-translated SIIT addresses ::ffff:0:0:0/96 (RFC 2765)
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0xFFFF
            && segs[5] == 0)
        // Deprecated IPv4-compatible addresses ::/96 (RFC 4291)
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0)
        // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
        || (segs[0] == 0x0064
            && segs[1] == 0xFF9B
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0)
        // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
        || (segs[0] == 0x0064 && segs[1] == 0xFF9B && segs[2] == 0x0001)
        // Discard-Only 100::/64 (RFC 6666)
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        // Teredo tunneling 2001::/32 (RFC 4380)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
        // 6to4 tunneling 2002::/16 (RFC 3056)
        || segs[0] == 0x2002
        // Unique Local Addresses fc00::/7
        || (segs[0] & 0xFE00) == 0xFC00
        // Link-local fe80::/10
        || (segs[0] & 0xFFC0) == 0xFE80
        // Site-local deprecated fec0::/10
        || (segs[0] & 0xFFC0) == 0xFEC0
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0DB8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn sign_ed25519_jwt(
        kp: &Ed25519KeyPair,
        kid: &str,
        claims: &serde_json::Value,
    ) -> (String, JwkSet) {
        let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h_b64}.{p_b64}");
        let sig = kp.sign(input.as_bytes());
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        let jwks = JwkSet {
            keys: vec![Jwk {
                kty: "OKP".to_owned(),
                kid: Some(kid.to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("EdDSA".to_owned()),
                crv: Some("Ed25519".to_owned()),
                n: None,
                e: None,
                x: Some(URL_SAFE_NO_PAD.encode(kp.public_key().as_ref())),
                y: None,
            }],
        };
        (token, jwks)
    }

    fn sign_es256_jwt(
        kp: &EcdsaKeyPair,
        kid: &str,
        claims: &serde_json::Value,
    ) -> (String, JwkSet) {
        let rng = SystemRandom::new();
        let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h_b64}.{p_b64}");
        let sig = kp.sign(&rng, input.as_bytes()).unwrap();
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let jwks = JwkSet {
            keys: vec![Jwk {
                kty: "EC".to_owned(),
                kid: Some(kid.to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("ES256".to_owned()),
                crv: Some("P-256".to_owned()),
                n: None,
                e: None,
                x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
                y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
            }],
        };
        (token, jwks)
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn id_token_verification_covers_eddsa_es256_multi_aud_azp_skew_and_rejects_weak_algs() {
        let rng = SystemRandom::new();
        let now = 1_750_000_000_i64;
        let base_claims = serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-123",
            "aud": "client-a",
            "exp": now + 300,
            "iat": now - 10,
            "nbf": now - 10,
            "nonce": "nonce-xyz",
            "email": "alice@example.com",
            "email_verified": true,
            "preferred_username": "alice",
            "name": "Alice"
        });
        let params = IdTokenValidationParams {
            expected_issuer: "https://idp.example.com",
            expected_client_id: "client-a",
            expected_nonce: "nonce-xyz",
            now_unix_secs: now,
        };

        // 1. EdDSA valid
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let (tok, jwks) = sign_ed25519_jwt(&ed_kp, "ed-1", &base_claims);
        let verified = verify_id_token(&tok, &jwks, &params).expect("valid EdDSA");
        assert_eq!(verified.sub, "user-123");
        assert!(verified.email_verified);

        // 2. ES256 valid + multi-aud with matching azp
        let ec_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref(), &rng)
                .unwrap();
        let mut multi_aud = base_claims.clone();
        multi_aud["aud"] = serde_json::json!(["client-a", "other-aud"]);
        multi_aud["azp"] = serde_json::json!("client-a");
        let (es_tok, es_jwks) = sign_es256_jwt(&ec_kp, "ec-1", &multi_aud);
        let verified_es = verify_id_token(&es_tok, &es_jwks, &params).expect("valid ES256");
        assert_eq!(verified_es.preferred_username.as_deref(), Some("alice"));

        // 3. Multi-aud WITHOUT azp must fail
        let mut no_azp = base_claims.clone();
        no_azp["aud"] = serde_json::json!(["client-a", "other-aud"]);
        let (bad_tok, bad_jwks) = sign_ed25519_jwt(&ed_kp, "ed-1", &no_azp);
        assert!(matches!(
            verify_id_token(&bad_tok, &bad_jwks, &params),
            Err(IdTokenError::InvalidClaim(_))
        ));

        // 4. Unknown kid returns IdTokenError::UnknownKid
        let empty_jwks = JwkSet { keys: vec![] };
        assert!(matches!(
            verify_id_token(&tok, &empty_jwks, &params),
            Err(IdTokenError::UnknownKid(Some(_)))
        ));

        // 5. alg: HS256 rejected
        let hs_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","kid":"ed-1"}"#);
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&base_claims).unwrap());
        let hs_tok = format!("{hs_hdr}.{p_b64}.AAAA");
        assert!(matches!(
            verify_id_token(&hs_tok, &jwks, &params),
            Err(IdTokenError::UnsupportedAlgorithm(_))
        ));

        // 6. Future nbf > 60s rejected
        let mut future_nbf = base_claims.clone();
        future_nbf["nbf"] = serde_json::json!(now + 120);
        let (nbf_tok, nbf_jwks) = sign_ed25519_jwt(&ed_kp, "ed-1", &future_nbf);
        assert!(matches!(
            verify_id_token(&nbf_tok, &nbf_jwks, &params),
            Err(IdTokenError::InvalidClaim(_))
        ));
    }

    #[test]
    fn ssrf_ip_filter_blocks_private_loopback_metadata_and_ipv4_mapped_v6() {
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            // N12: NAT64, 6to4, Teredo, deprecated IPv4-compatible, and discard prefixes
            "64:ff9b::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378::1",
            "::127.0.0.1",
            "::10.0.0.1",
            "100::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_oidc_ip(ip), "expected {bad} to be blocked");
        }
        for good in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:2800:220:1::248",
        ] {
            let ip: IpAddr = good.parse().unwrap();
            assert!(!is_forbidden_oidc_ip(ip), "expected {good} to be allowed");
        }
        assert!(validate_oidc_https_url("http://idp.example.com", "issuer").is_err());
        assert!(validate_oidc_https_url("https://user:pass@idp.example.com", "issuer").is_err());
        assert!(validate_oidc_https_url("https://idp.example.com", "issuer").is_ok());
    }

    #[test]
    fn f02_id_token_sub_preserves_exact_signed_whitespace_and_rejects_empty() {
        let rng = SystemRandom::new();
        let now = 1_750_000_000_i64;
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let params = IdTokenValidationParams {
            expected_issuer: "https://idp.example.com",
            expected_client_id: "client-a",
            expected_nonce: "nonce-xyz",
            now_unix_secs: now,
        };
        let make = |sub: &str| {
            let claims = serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": sub,
                "aud": "client-a",
                "exp": now + 300,
                "iat": now - 10,
                "nonce": "nonce-xyz",
            });
            sign_ed25519_jwt(&ed_kp, "ed-sub", &claims)
        };

        let (tok_plain, jwks_plain) = make("alice");
        let (tok_padded, jwks_padded) = make(" alice ");
        let c_plain = verify_id_token(&tok_plain, &jwks_plain, &params).unwrap();
        let c_padded = verify_id_token(&tok_padded, &jwks_padded, &params).unwrap();
        assert_eq!(c_plain.sub, "alice");
        assert_eq!(c_padded.sub, " alice ");
        assert_ne!(
            c_plain.sub, c_padded.sub,
            "F02: distinct signed sub values must never be conflated by trimming"
        );

        let (tok_empty, jwks_empty) = make("");
        let err = verify_id_token(&tok_empty, &jwks_empty, &params)
            .expect_err("empty sub must be rejected");
        assert!(matches!(err, IdTokenError::InvalidClaim(_)));
    }
}
