//! Sparse-capability session credentials.
//!
//! AXP's locked spec (§7.1) requires *unforgeable references where possession
//! is authority*.  Because the runtime is **stateful** (it stores live
//! sessions), the correct model is a **sparse capability**: a high-entropy,
//! opaque token is minted per session and stored server-side on the
//! [`Session`](crate::Session).  Knowing the unguessable value *is* the
//! authority — there is no signing key, no HMAC, and no JWT to verify.
//!
//! # Secret handling
//!
//! [`CapToken`] is treated as a secret throughout:
//!
//! - It deliberately does **not** implement `Display`, `PartialEq`, `Eq`,
//!   `Serialize`, or `Deserialize`, so it cannot accidentally be printed,
//!   compared in variable time, or serialized into logs/wire frames.
//! - Its hand-written [`Debug`](std::fmt::Debug) impl **redacts** the value, so
//!   the raw token can never leak into audit logs, panic messages, or error
//!   chains.
//! - The only way to read the raw value is the deliberately-named
//!   [`expose`](CapToken::expose), and the only way to check a presented value
//!   is the constant-time [`verify`](CapToken::verify).

use crate::Error;

/// Number of random bytes drawn from the OS CSPRNG per token.
const TOKEN_BYTES: usize = 32;

/// Human-readable prefix identifying a capability token on the wire.
const TOKEN_PREFIX: &str = "ct_";

/// An unforgeable session credential (a sparse capability).
///
/// Possession of the raw value *is* authority over the associated session.
/// The value is high-entropy random data and is treated as a secret: see the
/// module docs for the redaction and constant-time guarantees.
///
/// `Clone` is derived so the minted token can be both stored on the session and
/// returned to the caller.  No other common trait is derived on purpose — in
/// particular there is no `Debug`/`Display`/`PartialEq` that could leak or
/// timing-compare the secret.
#[derive(Clone)]
pub struct CapToken(String);

impl CapToken {
    /// Mint a fresh capability token from the operating-system CSPRNG.
    ///
    /// Reads `TOKEN_BYTES` bytes of OS entropy, lowercase-hex-encodes them,
    /// and prefixes the result with `"ct_"`.  The resulting token is
    /// `3 + 2 * TOKEN_BYTES` characters long.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Entropy`] if the OS entropy source cannot be read.  The
    /// underlying [`getrandom`] error is not propagated, so no host state leaks
    /// into the error; the call never panics.
    pub fn generate() -> Result<CapToken, Error> {
        let mut bytes = [0u8; TOKEN_BYTES];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::Entropy)?;

        // Hand-rolled lowercase hex encoding: two chars per byte, plus the
        // prefix. Avoids pulling in a `hex` dependency for a trivial encode.
        let mut token = String::with_capacity(TOKEN_PREFIX.len() + 2 * TOKEN_BYTES);
        token.push_str(TOKEN_PREFIX);
        for byte in bytes {
            use std::fmt::Write as _;
            // Writing to a String is infallible, but `write!` returns a Result;
            // discard it explicitly rather than unwrapping in library code.
            let _ = write!(token, "{byte:02x}");
        }

        Ok(CapToken(token))
    }

    /// Construct a [`CapToken`] from a caller-supplied raw token string.
    ///
    /// Rejects empty tokens and tokens containing any whitespace character.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidToken`] if `raw` is empty or contains
    /// whitespace.
    pub fn from_raw(raw: impl Into<String>) -> Result<Self, Error> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(Error::InvalidToken {
                reason: "token must not be empty".to_owned(),
            });
        }
        if raw.chars().any(char::is_whitespace) {
            return Err(Error::InvalidToken {
                reason: "token must not contain whitespace".to_owned(),
            });
        }
        Ok(Self(raw))
    }

    /// Expose the raw token string.
    ///
    /// The deliberately-explicit name signals that the caller is handling a
    /// secret.  Used by the transport handler to place the freshly minted token
    /// on the wire response back to the client.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison of this token against a `presented` value.
    ///
    /// Returns `true` only if `presented` exactly equals the stored token.  The
    /// comparison runs in time independent of how many leading bytes match, so
    /// an attacker cannot recover the credential byte-by-byte via a timing
    /// side-channel.  A length mismatch short-circuits to `false` (the lengths
    /// are not themselves secret).
    pub fn verify(&self, presented: &str) -> bool {
        ct_eq(self.0.as_bytes(), presented.as_bytes())
    }
}

impl std::fmt::Debug for CapToken {
    /// Redacts the secret so the raw token can never reach logs or panics.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CapToken(\"ct_…redacted\")")
    }
}

/// Constant-time equality of two byte strings of public length.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

/// The SHA-256 digest of a [`CapToken`]: what a session keeps to check tokens.
///
/// A session never holds the raw token, in memory or on disk (RFC 0002 §5). A
/// presented token is hashed and compared with the digest in constant time.
#[derive(Clone)]
pub struct TokenDigest(String);

impl TokenDigest {
    /// The digest of `token`.
    pub fn of(token: &CapToken) -> Self {
        Self(crate::artifact::sha256_hex(token.expose().as_bytes()))
    }

    /// A digest read back from storage: 64 lowercase hex characters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidToken`] when `hex` is not 64 lowercase hex characters.
    pub fn from_hex(hex: impl Into<String>) -> Result<Self, Error> {
        let hex = hex.into();
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::InvalidToken {
                reason: "token digest must be 64 lowercase hex characters".to_owned(),
            });
        }
        Ok(Self(hex))
    }

    /// The digest as 64 lowercase hex characters.
    pub fn as_hex(&self) -> &str {
        &self.0
    }

    /// Whether `presented` hashes to this digest. The comparison takes the same
    /// time wherever the first differing byte is.
    pub fn verify(&self, presented: &str) -> bool {
        let presented = crate::artifact::sha256_hex(presented.as_bytes());
        ct_eq(self.0.as_bytes(), presented.as_bytes())
    }
}

impl std::fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenDigest(…)")
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn token_digest_verifies_only_the_hashed_token() {
        let token = CapToken::generate().expect("token");
        let digest = TokenDigest::of(&token);
        assert!(digest.verify(token.expose()));
        assert!(!digest.verify("another-token"));
        assert!(!digest.verify(""));
        assert!(!digest.as_hex().contains(token.expose()));
        assert!(
            !format!("{digest:?}").contains(digest.as_hex()),
            "Debug is redacted"
        );

        let back = TokenDigest::from_hex(digest.as_hex().to_owned()).expect("roundtrip");
        assert!(back.verify(token.expose()));
        assert!(TokenDigest::from_hex("ABC".to_owned()).is_err());
        assert!(TokenDigest::from_hex("g".repeat(64)).is_err());
        assert!(
            TokenDigest::from_hex("A".repeat(64)).is_err(),
            "uppercase is refused"
        );
    }

    use super::*;

    /// Expected token length: prefix + two hex chars per random byte.
    const EXPECTED_LEN: usize = TOKEN_PREFIX.len() + 2 * TOKEN_BYTES;

    #[test]
    fn generate_produces_prefixed_token_of_expected_length() {
        let token = CapToken::generate().expect("entropy");
        let raw = token.expose();
        assert!(raw.starts_with("ct_"), "expected ct_ prefix, got: {raw}");
        assert_eq!(raw.len(), EXPECTED_LEN, "unexpected token length: {raw}");
        // 3 prefix chars + 64 hex chars.
        assert_eq!(raw.len(), 3 + 64);
        assert!(
            raw[3..].bytes().all(|b| b.is_ascii_hexdigit()),
            "body must be lowercase hex: {raw}"
        );
    }

    #[test]
    fn two_generated_tokens_differ() {
        let a = CapToken::generate().expect("entropy");
        let b = CapToken::generate().expect("entropy");
        assert_ne!(a.expose(), b.expose(), "tokens must be unguessable/unique");
    }

    #[test]
    fn verify_accepts_exact_token() {
        let token = CapToken::generate().expect("entropy");
        let raw = token.expose().to_owned();
        assert!(token.verify(&raw));
    }

    #[test]
    fn verify_rejects_wrong_truncated_and_empty() {
        let token = CapToken::generate().expect("entropy");
        let raw = token.expose().to_owned();

        // Wrong token (same length, different content).
        let mut wrong = String::from("ct_");
        wrong.push_str(&"f".repeat(64));
        assert!(!token.verify(&wrong), "wrong token must be rejected");

        // Truncated token.
        assert!(
            !token.verify(&raw[..raw.len() - 1]),
            "truncated token must be rejected"
        );

        // Empty string.
        assert!(!token.verify(""), "empty string must be rejected");
    }

    #[test]
    fn debug_output_redacts_raw_token() {
        let token = CapToken::generate().expect("entropy");
        let raw = token.expose().to_owned();
        let debug = format!("{token:?}");
        assert!(
            !debug.contains(&raw),
            "Debug output must not contain the raw token: {debug}"
        );
        assert!(
            debug.contains("redacted"),
            "Debug output should signal redaction: {debug}"
        );
    }

    #[test]
    fn from_raw_accepts_non_empty_token_without_whitespace() {
        let token = CapToken::from_raw("bootstrap-secret-123").expect("valid token");
        assert!(token.verify("bootstrap-secret-123"));
        assert!(!token.verify("bootstrap-secret-124"));
        assert!(!format!("{token:?}").contains("bootstrap-secret-123"));
    }

    #[test]
    fn from_raw_rejects_empty_and_whitespace() {
        for raw in ["", " ", "\t", "tok en", "tok\nen", " leading", "trailing "] {
            let err = CapToken::from_raw(raw).expect_err("invalid token must fail");
            assert!(
                matches!(err, Error::InvalidToken { .. }),
                "expected InvalidToken for {raw:?}, got {err:?}"
            );
        }
    }
}
