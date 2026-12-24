// SPDX-License-Identifier: Apache-2.0
//! Sealing the refresh tokens of the sign-in service before they are stored. The key comes from
//! the client secret, which is not in the database, so a copy of the database opens none of them.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{Salt, HKDF_SHA256};

use crate::csrf::random_bytes;

/// Separates this use of the client secret from any other.
const PURPOSE: &[u8] = b"kipu refresh grant v1";

/// The key that seals refresh tokens.
pub(crate) struct GrantKey(LessSafeKey);

impl fmt::Debug for GrantKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantKey(..)")
    }
}

impl GrantKey {
    /// The key for a client secret. `None` only if the cryptography library refuses its input.
    pub(crate) fn derive(client_secret: &str) -> Option<Self> {
        let master = Salt::new(HKDF_SHA256, PURPOSE).extract(client_secret.as_bytes());
        let material = master.expand(&[PURPOSE], &AES_256_GCM).ok()?;
        Some(Self(LessSafeKey::new(UnboundKey::from(material))))
    }

    /// Seal the refresh token of `subject`.
    pub(crate) fn seal(&self, subject: &str, grant: &str) -> Option<String> {
        let nonce = random_bytes::<NONCE_LEN>();
        let mut sealed = grant.as_bytes().to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(subject.as_bytes()),
                &mut sealed,
            )
            .ok()?;
        Some(URL_SAFE_NO_PAD.encode([nonce.as_slice(), &sealed].concat()))
    }

    /// The refresh token of `subject`, or `None` when it was sealed for somebody else, with
    /// another client secret, or was changed.
    pub(crate) fn open(&self, subject: &str, sealed: &str) -> Option<String> {
        let bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        let (nonce, body) = bytes.split_first_chunk::<NONCE_LEN>()?;
        let mut body = body.to_vec();
        let plain = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(subject.as_bytes()),
                &mut body,
            )
            .ok()?;
        String::from_utf8(plain.to_vec()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_opens_only_for_its_person_with_the_same_secret() {
        let key = GrantKey::derive("secret").unwrap();
        let sealed = key.seal("ada", "refresh-token").unwrap();
        assert!(!sealed.contains("refresh-token"));
        assert_eq!(key.open("ada", &sealed).as_deref(), Some("refresh-token"));
        assert_eq!(key.open("grace", &sealed), None);
        let other = GrantKey::derive("other").unwrap();
        assert_eq!(other.open("ada", &sealed), None);
        assert_ne!(key.seal("ada", "refresh-token").unwrap(), sealed);
    }

    #[test]
    fn damaged_text_opens_nothing() {
        let key = GrantKey::derive("secret").unwrap();
        let sealed = key.seal("ada", "refresh-token").unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(&sealed).unwrap();
        bytes[NONCE_LEN] ^= 1;
        for bad in ["", "AAAA", "not base64!", &URL_SAFE_NO_PAD.encode(bytes)] {
            assert_eq!(key.open("ada", bad), None, "{bad}");
        }
    }
}
