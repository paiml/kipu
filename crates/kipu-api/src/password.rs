// SPDX-License-Identifier: Apache-2.0
//! Argon2id password hashing for stored accounts.
//!
//! Only the PHC-format hash is ever stored. The plaintext is not kept anywhere.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::rngs::OsRng;
use rand::RngCore;

/// Bytes of random salt for each hash.
const SALT_BYTES: usize = 16;

/// A valid Argon2id hash with the default parameters, of a password nobody knows. Verifying
/// against it costs what a real check costs, so an unknown handle takes as long as a known one.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OOMYN2/F2900BB0j6QXIA$C9pWjxF6ViN4i2uj42j1/H3WSl0TolCCk9QSSL3ycSM";

/// Hash `password` with Argon2id, default parameters and a fresh random salt. The result is the
/// PHC string, which starts with `$argon2id$`.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let mut salt_bytes = [0u8; SALT_BYTES];
    OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)?;
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

/// Whether `password` matches the stored PHC `stored_hash`. Any parse failure is `false`.
#[must_use]
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    match PasswordHash::new(stored_hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Run a verification that always fails, with the same cost as a real one. Call it when the
/// handle does not exist, so the answer does not reveal which handles do.
pub fn dummy_verify(password: &str) {
    let _ = verify_password(password, DUMMY_HASH);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verifies(hash: &str, password: &str) -> bool {
        let parsed = PasswordHash::new(hash).unwrap();
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }

    #[test]
    fn hash_is_argon2id_phc_and_verifies_the_password() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verifies(&hash, "correct horse battery"));
    }

    #[test]
    fn wrong_password_does_not_verify() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(!verifies(&hash, "correct horse batter"));
    }

    #[test]
    fn verify_accepts_the_right_password_only() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("correct horse batter", &hash));
        assert!(!verify_password("", &hash));
    }

    #[test]
    fn a_malformed_stored_hash_never_verifies() {
        for bad in ["", "plaintext", "$argon2id$v=19$broken", "$bcrypt$x"] {
            assert!(!verify_password("anything", bad), "{bad}");
        }
    }

    #[test]
    fn dummy_hash_is_a_valid_default_argon2id_hash() {
        let parsed = PasswordHash::new(DUMMY_HASH).unwrap();
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
        let params = argon2::Params::try_from(&parsed).unwrap();
        let default = argon2::Params::default();
        assert_eq!(params.m_cost(), default.m_cost());
        assert_eq!(params.t_cost(), default.t_cost());
        assert_eq!(params.p_cost(), default.p_cost());
    }

    #[test]
    fn dummy_hash_never_matches_a_password() {
        assert!(!verify_password("", DUMMY_HASH));
        assert!(!verify_password("any guess at all", DUMMY_HASH));
        dummy_verify("any guess at all");
    }

    #[test]
    fn same_password_gets_a_different_salt_each_time() {
        let first = hash_password("same-password-here").unwrap();
        let second = hash_password("same-password-here").unwrap();
        assert_ne!(first, second);
    }
}
