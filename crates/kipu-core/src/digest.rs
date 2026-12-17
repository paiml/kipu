// SPDX-License-Identifier: Apache-2.0
//! Content digests: `blake3:<hex>` and `sha256:<hex>`.

use std::fmt;
use std::str::FromStr;

use sha2::{Digest as _, Sha256};

use crate::error::{CoreError, Result};

const HEX_LEN: usize = 64;

/// Hash algorithm named in a digest string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Algorithm {
    /// Primary content address.
    Blake3,
    /// Recorded alongside for compatibility.
    Sha256,
}

impl Algorithm {
    /// The prefix used in digest strings.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Blake3 => "blake3",
            Algorithm::Sha256 => "sha256",
        }
    }
}

/// A digest in `<algorithm>:<64 lowercase hex>` form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest {
    algorithm: Algorithm,
    bytes: [u8; 32],
}

impl Digest {
    /// Build a digest from raw bytes.
    #[must_use]
    pub fn new(algorithm: Algorithm, bytes: [u8; 32]) -> Self {
        Self { algorithm, bytes }
    }

    /// BLAKE3 digest of `data`.
    #[must_use]
    pub fn blake3_of(data: &[u8]) -> Self {
        Self::new(Algorithm::Blake3, *blake3::hash(data).as_bytes())
    }

    /// SHA-256 digest of `data`.
    #[must_use]
    pub fn sha256_of(data: &[u8]) -> Self {
        Self::new(Algorithm::Sha256, Sha256::digest(data).into())
    }

    /// Parse bare hex for a known algorithm (as used in manifest entries).
    pub fn from_hex(algorithm: Algorithm, hex_str: &str) -> Result<Self> {
        let bad = || CoreError::InvalidDigest(hex_str.to_owned());
        if hex_str.len() != HEX_LEN || hex_str.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(bad());
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(hex_str, &mut bytes).map_err(|_| bad())?;
        Ok(Self { algorithm, bytes })
    }

    /// The algorithm of this digest.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Lowercase hex without the algorithm prefix.
    #[must_use]
    pub fn hex(&self) -> String {
        hex::encode(self.bytes)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.as_str(), self.hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

impl FromStr for Digest {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        let (prefix, rest) = s
            .split_once(':')
            .ok_or_else(|| CoreError::InvalidDigest(s.to_owned()))?;
        let algorithm = match prefix {
            "blake3" => Algorithm::Blake3,
            "sha256" => Algorithm::Sha256,
            _ => return Err(CoreError::InvalidDigest(s.to_owned())),
        };
        Self::from_hex(algorithm, rest)
    }
}

impl serde::Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn blake3_of_empty_matches_known_vector() {
        let d = Digest::blake3_of(b"");
        assert_eq!(
            d.to_string(),
            "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn rejects_uppercase_short_and_unknown_prefix() {
        let upper = format!("blake3:{}", "A".repeat(64));
        assert!(upper.parse::<Digest>().is_err());
        assert!("blake3:abcd".parse::<Digest>().is_err());
        assert!(format!("md5:{}", "a".repeat(64)).parse::<Digest>().is_err());
        assert!("nocolon".parse::<Digest>().is_err());
    }

    proptest! {
        #[test]
        fn display_parse_round_trips(bytes in any::<[u8; 32]>(), sha in any::<bool>()) {
            let alg = if sha { Algorithm::Sha256 } else { Algorithm::Blake3 };
            let d = Digest::new(alg, bytes);
            prop_assert_eq!(d.to_string().parse::<Digest>().unwrap(), d);
        }
    }
}
