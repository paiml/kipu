// SPDX-License-Identifier: Apache-2.0
//! Ed25519 keys and detached signatures over revision ids.
//!
//! A signature covers the UTF-8 bytes of the revision id string, such as `blake3:aa91…`. The id is
//! the digest of the manifest, so it covers every file, the author, the time and the history.
//!
//! Keys are read in the forms that people have them in: 64 hexadecimal characters, base64, the PEM
//! files of OpenSSL and the PEM files of aprender.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, VerifyingKey};

use crate::digest::Digest;
use crate::error::{CoreError, Result};

/// The only signature algorithm.
pub const ALGORITHM: &str = "ed25519";
/// Bytes of a public key, and of the seed that is the secret key.
const KEY_BYTES: usize = 32;
/// Longest key text that is looked at.
const MAX_KEY_TEXT: usize = 4096;
/// What comes before the key bytes in the `SubjectPublicKeyInfo` form that OpenSSL writes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// What comes before the seed in the PKCS#8 form that OpenSSL writes.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// What the signature of a revision is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureState {
    /// Valid, by a key of the author or of the organization that owns the model.
    Verified,
    /// Valid, by a key that was revoked later.
    RevokedKey,
    /// The key is not registered here, or belongs to someone else.
    UnknownKey,
    /// The signature does not match the revision.
    Invalid,
}

impl SignatureState {
    /// Stable lowercase name used on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::RevokedKey => "revoked_key",
            Self::UnknownKey => "unknown_key",
            Self::Invalid => "invalid",
        }
    }

    /// The state with the wire name `name`, when there is one.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::Verified,
            Self::RevokedKey,
            Self::UnknownKey,
            Self::Invalid,
        ]
        .into_iter()
        .find(|state| state.as_str() == name)
    }
}

/// A public key that is a valid point on the curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Read a public key from PEM text, or from the base64 of its DER form. The private key of a
    /// pair is refused with a message that says so, because pasting it is an easy mistake. So are
    /// 32 bytes without any mark, because a private key looks the same.
    pub fn parse(text: &str) -> Result<Self> {
        let body = pem_body(text)?;
        if body.label.is_some_and(is_secret_label) {
            return Err(CoreError::InvalidKey(
                "this is a private key; register the public key",
            ));
        }
        let bytes = key_bytes(&body.text, &SPKI_PREFIX)
            .ok_or(CoreError::InvalidKey("this is not an Ed25519 public key"))?;
        let marked = body.label.is_some()
            || STANDARD
                .decode(&body.text)
                .is_ok_and(|der| der.starts_with(&SPKI_PREFIX));
        if !marked {
            return Err(CoreError::InvalidKey(
                "32 bare bytes could be a private key; use the text that kipu key generate prints, or a PEM file",
            ));
        }
        Self::from_bytes(&bytes)
    }

    fn from_bytes(bytes: &[u8; KEY_BYTES]) -> Result<Self> {
        let key = VerifyingKey::from_bytes(bytes)
            .map_err(|_| CoreError::InvalidKey("this is not an Ed25519 public key"))?;
        if key.is_weak() {
            return Err(CoreError::InvalidKey("this public key is not safe to use"));
        }
        Ok(Self(key))
    }

    /// The base64 of the key's DER form, on one line. This is the stored form, and it says that it
    /// is a public key.
    #[must_use]
    pub fn to_base64(&self) -> String {
        let mut der = SPKI_PREFIX.to_vec();
        der.extend_from_slice(self.0.as_bytes());
        STANDARD.encode(der)
    }

    /// `SHA256:` and the unpadded base64 of the SHA-256 of the key bytes.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = Digest::sha256_of(self.0.as_bytes());
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest.as_bytes()))
    }

    /// Whether `signature`, in base64, is this key's signature of `revision`.
    #[must_use]
    pub fn signed(&self, revision: &Digest, signature: &str) -> bool {
        decode_signature(signature).is_some_and(|signature| {
            self.0
                .verify_strict(revision.to_string().as_bytes(), &signature)
                .is_ok()
        })
    }
}

/// The secret half of a key pair. Its bytes are cleared from memory when it is dropped, and it is
/// never shown by `Debug`.
pub struct SecretKey(ed25519_dalek::SigningKey);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SecretKey")
            .field(&self.public().fingerprint())
            .finish()
    }
}

impl SecretKey {
    /// The key pair that belongs to 32 random bytes.
    #[must_use]
    pub fn from_seed(seed: &[u8; KEY_BYTES]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// Read a secret key in any of the accepted forms.
    pub fn parse(text: &str) -> Result<Self> {
        let body = pem_body(text)?;
        if body.label.is_some_and(|label| !is_secret_label(label)) {
            return Err(CoreError::InvalidKey("this file holds no private key"));
        }
        key_bytes(&body.text, &PKCS8_PREFIX)
            .map(|seed| Self::from_seed(&seed))
            .ok_or(CoreError::InvalidKey(
                "this is not an unencrypted Ed25519 private key",
            ))
    }

    /// The key as a PKCS#8 PEM file, which OpenSSL reads too.
    #[must_use]
    pub fn to_pem(&self) -> String {
        let mut der = PKCS8_PREFIX.to_vec();
        der.extend_from_slice(self.0.as_bytes());
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    /// The public half.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// The signature of `revision`, in base64.
    #[must_use]
    pub fn sign(&self, revision: &Digest) -> String {
        let signature = self.0.sign(revision.to_string().as_bytes());
        STANDARD.encode(signature.to_bytes())
    }
}

/// Whether `text` is base64 of the right length for a signature.
#[must_use]
pub fn is_signature_shaped(text: &str) -> bool {
    decode_signature(text).is_some()
}

fn decode_signature(text: &str) -> Option<Signature> {
    let bytes = STANDARD.decode(text).ok()?;
    Signature::from_slice(&bytes).ok()
}

/// The part of a key file that holds the key.
struct KeyText<'a> {
    /// The PEM label, when the text is PEM.
    label: Option<&'a str>,
    /// Base64 or hexadecimal text without whitespace.
    text: String,
}

/// Take the first PEM block out of `text`, or the whole text when it is not PEM.
fn pem_body(text: &str) -> Result<KeyText<'_>> {
    if text.len() > MAX_KEY_TEXT {
        return Err(CoreError::InvalidKey("the key text is too long"));
    }
    let compact = |part: &str| part.split_whitespace().collect::<String>();
    let Some((_, rest)) = text.split_once("-----BEGIN ") else {
        return Ok(KeyText {
            label: None,
            text: compact(text),
        });
    };
    let block = rest.split_once("-----").and_then(|(label, rest)| {
        let (body, _) = rest.split_once("-----END ")?;
        Some(KeyText {
            label: Some(label),
            text: compact(body),
        })
    });
    block.ok_or(CoreError::InvalidKey("the PEM block is not complete"))
}

/// `PRIVATE KEY` is the label of OpenSSL and `… SIGNING KEY` the one of aprender.
fn is_secret_label(label: &str) -> bool {
    label.contains("PRIVATE") || label.contains("SIGNING")
}

/// The 32 key bytes in hexadecimal or base64 text, with or without the DER `prefix`.
fn key_bytes(text: &str, prefix: &[u8]) -> Option<[u8; KEY_BYTES]> {
    let bytes = match hex::decode(text) {
        Ok(bytes) if bytes.len() == KEY_BYTES => bytes,
        _ => STANDARD.decode(text).ok()?,
    };
    let key = bytes.strip_prefix(prefix).unwrap_or(&bytes);
    key.try_into().ok()
}

#[cfg(test)]
mod tests;
