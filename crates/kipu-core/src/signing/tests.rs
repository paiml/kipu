// SPDX-License-Identifier: Apache-2.0
//! Tests of key formats and signatures. The fixed values come from RFC 8032 and from OpenSSL.

use super::*;

/// The first test vector of RFC 8032, section 7.1.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn secret() -> SecretKey {
    SecretKey::parse(SEED).expect("a hexadecimal seed")
}

fn revision() -> Digest {
    Digest::blake3_of(b"a manifest")
}

fn pem(label: &str, bytes: &[u8]) -> String {
    let body = STANDARD.encode(bytes);
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

#[test]
fn a_seed_gives_the_public_key_of_the_rfc() {
    let raw = hex::decode(PUBLIC).expect("hex");
    let expected = PublicKey::parse(&pem("PUBLIC KEY", &raw)).expect("a public key");
    assert_eq!(secret().public(), expected);
}

#[test]
fn every_form_of_a_public_key_is_the_same_key() {
    let key = secret().public();
    let raw = hex::decode(PUBLIC).expect("hex");
    let der = [SPKI_PREFIX.as_slice(), &raw].concat();
    let forms = [
        key.to_base64(),
        format!("  {}\n", key.to_base64()),
        pem("PUBLIC KEY", &der),
        pem("PACHA ED25519 VERIFYING KEY", &raw),
    ];
    for form in forms {
        assert_eq!(
            PublicKey::parse(&form).expect("a public key"),
            key,
            "{form}"
        );
    }
}

#[test]
fn every_form_of_a_secret_key_is_the_same_key() {
    let raw = hex::decode(SEED).expect("hex");
    let forms = [
        secret().to_pem(),
        STANDARD.encode(&raw),
        pem("PACHA ED25519 SIGNING KEY", &raw),
        pem("PACHA SIGNING KEY", &raw),
    ];
    for form in forms {
        let key = SecretKey::parse(&form).expect("a secret key");
        assert_eq!(key.public(), secret().public(), "{form}");
    }
}

#[test]
fn a_private_key_is_not_taken_for_a_public_one_and_the_other_way_round() {
    let refused = PublicKey::parse(&secret().to_pem()).expect_err("a private key");
    assert!(refused.to_string().contains("private key"));
    let public = pem("PUBLIC KEY", &[1; 44]);
    assert!(SecretKey::parse(&public).is_err());
}

#[test]
fn bare_bytes_are_not_taken_for_a_public_key() {
    let raw = hex::decode(PUBLIC).expect("hex");
    for text in [PUBLIC.to_owned(), STANDARD.encode(raw), SEED.to_owned()] {
        let refused = PublicKey::parse(&text).expect_err("bare bytes");
        assert!(refused.to_string().contains("could be a private key"));
    }
}

#[test]
fn every_signature_state_is_read_back_from_its_name() {
    for name in ["verified", "revoked_key", "unknown_key", "invalid"] {
        assert_eq!(
            SignatureState::parse(name).map(SignatureState::as_str),
            Some(name)
        );
    }
    assert_eq!(SignatureState::parse("Verified"), None);
}

#[test]
fn text_that_is_no_key_is_refused() {
    let long = "a".repeat(MAX_KEY_TEXT + 1);
    let short = &PUBLIC[..62];
    let encrypted = pem("ENCRYPTED PRIVATE KEY", &[7; 48]);
    let weak = pem("PUBLIC KEY", &[0; 32]);
    for text in [
        "",
        "hello",
        short,
        &long,
        "-----BEGIN PUBLIC KEY-----",
        &weak,
    ] {
        assert!(PublicKey::parse(text).is_err(), "{text:.20}");
    }
    assert!(SecretKey::parse(&encrypted).is_err());
}

#[test]
fn a_signature_holds_for_one_revision_and_one_key() {
    let signature = secret().sign(&revision());
    let public = secret().public();
    assert!(is_signature_shaped(&signature));
    assert!(public.signed(&revision(), &signature));
    assert!(!public.signed(&Digest::blake3_of(b"another"), &signature));
    let other = SecretKey::from_seed(&[7; 32]).public();
    assert!(!other.signed(&revision(), &signature));
    assert!(!public.signed(&revision(), "bm90IGEgc2lnbmF0dXJl"));
    assert!(!is_signature_shaped("bm90IGEgc2lnbmF0dXJl"));
}

#[test]
fn the_fingerprint_is_the_sha256_of_the_key_bytes() {
    let print = secret().public().fingerprint();
    assert!(print.starts_with("SHA256:"));
    assert_eq!(print.len(), "SHA256:".len() + 43);
}

#[test]
fn debug_never_shows_the_secret() {
    let shown = format!("{:?}", secret());
    assert!(shown.contains("SHA256:"));
    assert!(!shown.contains(&SEED[..16]));
}

/// A key pair that OpenSSL made and a signature that it wrote with `openssl pkeyutl -sign -rawin`.
#[test]
fn a_signature_made_by_openssl_holds() {
    let key = "-----BEGIN PUBLIC KEY-----\n\
         MCowBQYDK2VwAyEAeKdSCdtgaREw/OZ8JCFAkYSJJ5Ui9xAIBZ9fEwVZFFU=\n\
         -----END PUBLIC KEY-----\n";
    let signature =
        "Kp5KB6g51sGJWpER+oX9UMG8faO/BGuaEbceatRSqNzL+UIJ1zmxR6gYYT27VokzF40ojgxK09a1e0mS4ltSDg==";
    let revision: Digest = format!("blake3:{}", "ab".repeat(32))
        .parse()
        .expect("a revision id");
    let key = PublicKey::parse(key).expect("a public key");
    assert!(key.signed(&revision, signature));
}
