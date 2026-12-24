// SPDX-License-Identifier: Apache-2.0
//! Tests of the ID token verifier: good tokens of both algorithms, one fault per claim check, and
//! hostile tokens and key sets that must be refused without a panic.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use serde_json::{json, Value};

use crate::oidc_jwt::{key_id, verify, Expected, KeySet, TokenFault};

const NOW: i64 = 1_800_000_000;
const ISSUER: &str = "https://sso.example.test";
const CLIENT: &str = "kipu-client";
const NONCE: &str = "nonce-value-123";
const EC_KID: &str = "ec-key";
const RSA_KID: &str = "rsa-key";

/// A TEST KEY, NOT A SECRET: a 2048-bit RSA private key in PKCS#8 form, made with openssl only so
/// that the RS256 path can be exercised. It signs nothing outside these tests.
const TEST_ONLY_RSA_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCsrNaizHuUTAtV
Iy093oopk4dnzvfmCP/jcWRCj4Y6r3QciGliCU1I/6X+aOn+cs8vlaBeI2NTeHDb
dlAmEJIp7tiwq/TaUfobAsjkw0Bb2A+UNAYXsIjcHZDXlSSLlWhhLu+HoZgVm/ga
Do4j/kmaCS0HtUTVii1e0CwHVuNKStwFHVTp19Ip2+Xq39couBNzQwxy2jL22icv
gDQAgaCgBaNaxJo0GNu6pCUWlaQplNNKODg/4narkPz/9P6J+7IcwMVcZEwiufng
RoNtpUnvBhwGiMUzr2Eo+yeQV6m8oROPpVtrGd0zESem3xfQjHB079/8sUqE1Fd1
/hFhmfbNAgMBAAECggEABBiDbNAh3EYjfKz9bTrClzLfIti3a5bqDuiJIsUJv4ma
3PRlX4Rt913M/6hYaIcrn+rSJ3l6aSfxsVrwkr6Q4Pq/3AzwHV+VaZ+ayUZSV/tb
fz3uqRAwZtwyq9JnUAJGvAtjdhmgpF6TN3cB6xukfklabpTfoZsJ8XZJnRD0CjaL
YOGAtF7I8P/6h1vdTqEw/nqDpbnFz2o1752p4DXjKqxcTpQABTS3yh1lptl/xOrP
DyTc0bmOUTTGpLG7BFPDkNsaz0LIdTDn4183kAT8XloWIfY8yqOyTFF9KqI9Egj/
SSNa7QbJTkBB06oipKJE9NNDCrX6aZSo1MrdBZ10kQKBgQDU+/ChIfzUZ98gkWs4
KNsSIJLB1GiM6CBwTcky6H5pSHr6haO5+nhoFtKAIGTPrGvpurQMv75oRzsbpPQj
Q2WUe/Ro6fsdUKTOYu8ux7l8RcUQrcv+kal7nml5VqXDicKdqbRU2c28rHNefait
/HV1Y3ysYauj0fu75uQpKVvBqQKBgQDPjMaqvnhghVCXBJQ2gkrpKz7i6U48YeMT
DO2ECaRL6tij5vIsBxy0t6HsuRGFSkKGQ7FMlmTFEJQnwy+slBsdcZalq7SSYDoL
vgtXFFVNJxRV25l98g+fjGpn98FDclfcjk6OHw38nmcZIKe/QTTwLvmFyXWdjIuh
/VMVLofKhQKBgQDBM9HyuVwaaidT6dYzWYxwgy/duIsm1yMl/Mn47kJNyzwTqcr9
2CIFej51j+0jHiu+GGlf70gQXB1YVGhK3MZ2zYLG8QmkbBU0SzbhXrf57Wh4Ws/k
G8p8oxTWxy0TlhH+54T4O6OP9XeqTZ8IRS1f0WG1FdyXfNI4f5iVZjkgEQKBgQC0
xG/kFrDRoEtovNw5/ZExNDE5gOpbPQaBeSkFb0BhvtGhL2yNXERsQeQOQcI4zUzT
k/HAOtzZpm7jkuTa8sQLCPukn8BOHPFxeLx3w4XoBLl5biJpx4JD/BBRLUBudhCA
UJGqxvFvrKcvA3oW4bwx1TgOhkCiT97t362VLUmn4QKBgDDFT5AzuQ6OVmO8JNh4
ysgzl/OQooRUw3XgsM/KrGwuL8KgDaUbeyW0hPRMFhKcd+r6sh4AI+dUBSUu5nE+
UOIrgZgT9jtczeryi0ykxIKokYm4x/+HqHe1l1lEIGpeHBtLaHS+dInqheOGa8ow
Gqyl1GJPJgfZbuRD7FwR4MQZ
-----END PRIVATE KEY-----
";

/// The modulus of [`TEST_ONLY_RSA_PKCS8_PEM`], base64url without padding.
const TEST_ONLY_RSA_MODULUS: &str = "rKzWosx7lEwLVSMtPd6KKZOHZ8735gj_43FkQo-GOq90HIhpYglNSP-l_mjp_nLPL5WgXiNjU3hw23ZQJhCSKe7YsKv02lH6GwLI5MNAW9gPlDQGF7CI3B2Q15Uki5VoYS7vh6GYFZv4Gg6OI_5JmgktB7VE1YotXtAsB1bjSkrcBR1U6dfSKdvl6t_XKLgTc0MMctoy9tonL4A0AIGgoAWjWsSaNBjbuqQlFpWkKZTTSjg4P-J2q5D8__T-ifuyHMDFXGRMIrn54EaDbaVJ7wYcBojFM69hKPsnkFepvKETj6VbaxndMxEnpt8X0IxwdO_f_LFKhNRXdf4RYZn2zQ";

/// Holds the key pairs of the issuer, and a second EC key that stands for an attacker.
struct Keys {
    rng: SystemRandom,
    ec: EcdsaKeyPair,
    rsa: RsaKeyPair,
    point: Vec<u8>,
}

impl Keys {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let point = ec.public_key().as_ref().to_vec();
        let rsa = RsaKeyPair::from_pkcs8(&pem_body(TEST_ONLY_RSA_PKCS8_PEM)).unwrap();
        Self {
            rng,
            ec,
            rsa,
            point,
        }
    }

    /// The public key of the EC key, as a JSON Web Key.
    fn ec_jwk(&self, kid: Option<&str>) -> Value {
        let mut jwk = json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
            "x": b64(&self.point[1..33]), "y": b64(&self.point[33..65]),
        });
        put_kid(&mut jwk, kid);
        jwk
    }

    /// Signs `input` with the algorithm named by `alg`; any name but ES256 signs with RSA.
    fn sign(&self, alg: &str, input: &[u8]) -> Vec<u8> {
        if alg == "ES256" {
            return self.ec.sign(&self.rng, input).unwrap().as_ref().to_vec();
        }
        let mut signature = vec![0; self.rsa.public().modulus_len()];
        self.rsa
            .sign(&RSA_PKCS1_SHA256, &self.rng, input, &mut signature)
            .unwrap();
        signature
    }
}

fn pem_body(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    STANDARD.decode(body).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn put_kid(value: &mut Value, kid: Option<&str>) {
    if let Some(kid) = kid {
        value["kid"] = json!(kid);
    }
}

fn rsa_jwk(kid: Option<&str>, alg: &str) -> Value {
    let mut jwk = json!({
        "kty": "RSA", "alg": alg, "use": "sig", "n": TEST_ONLY_RSA_MODULUS, "e": "AQAB",
    });
    put_kid(&mut jwk, kid);
    jwk
}

fn key_set(entries: &[Value]) -> KeySet {
    KeySet::parse(json!({ "keys": entries }).to_string().as_bytes()).unwrap()
}

/// A key set with the EC key and the RSA key, both named by their key ids.
fn both_keys(keys: &Keys) -> KeySet {
    key_set(&[keys.ec_jwk(Some(EC_KID)), rsa_jwk(Some(RSA_KID), "RS256")])
}

fn expected() -> Expected<'static> {
    Expected {
        issuer: ISSUER,
        client_id: CLIENT,
        nonce: Some(NONCE),
        now: NOW,
    }
}

fn header_text(alg: &str, kid: Option<&str>) -> String {
    let mut header = json!({ "alg": alg, "typ": "JWT" });
    put_kid(&mut header, kid);
    header.to_string()
}

/// The header and payload, both given as JSON text, signed with `alg`.
fn compact(keys: &Keys, alg: &str, header: &str, payload: &str) -> String {
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let signature = keys.sign(alg, input.as_bytes());
    format!("{input}.{}", b64(&signature))
}

/// The key id that a token of `alg` is signed with in these tests.
fn kid_of(alg: &str) -> &'static str {
    if alg == "ES256" {
        EC_KID
    } else {
        RSA_KID
    }
}

/// A token of `alg` for the claims, signed with the key that its header names.
fn token(keys: &Keys, alg: &str, claims: &Value) -> String {
    compact(
        keys,
        alg,
        &header_text(alg, Some(kid_of(alg))),
        &claims.to_string(),
    )
}

fn claims() -> Value {
    json!({
        "iss": ISSUER, "aud": CLIENT, "sub": "subject-1", "nonce": NONCE,
        "iat": NOW, "exp": NOW + 600,
    })
}

/// The good claims with some of them replaced; `Value::Null` removes the claim.
fn edited(edits: &[(&str, Value)]) -> Value {
    let mut claims = claims();
    for (name, value) in edits {
        match (value, claims.as_object_mut()) {
            (Value::Null, Some(object)) => {
                object.remove(*name);
            }
            (value, Some(object)) => {
                object.insert((*name).to_owned(), value.clone());
            }
            (_, None) => {}
        }
    }
    claims
}

fn fault_of(token: &str, keys: &KeySet) -> Option<TokenFault> {
    verify(token, keys, &expected()).err()
}

fn flip_signature(token: &str) -> String {
    let (input, signature) = token.rsplit_once('.').unwrap();
    let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
    bytes[0] ^= 1;
    format!("{input}.{}", b64(&bytes))
}

#[test]
fn es256_token_verifies_and_yields_its_claims() {
    let keys = Keys::new();
    let claims = verify(
        &token(&keys, "ES256", &claims()),
        &both_keys(&keys),
        &expected(),
    )
    .unwrap();
    assert_eq!(claims["sub"], "subject-1");
}

#[test]
fn rs256_token_verifies_with_the_test_key() {
    let keys = Keys::new();
    let claims = verify(
        &token(&keys, "RS256", &claims()),
        &both_keys(&keys),
        &expected(),
    )
    .unwrap();
    assert_eq!(claims["iss"], ISSUER);
}

#[test]
fn boundary_values_are_accepted() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let long_subject = "s".repeat(255);
    let accepted = [
        edited(&[("exp", json!(NOW - 59))]),
        edited(&[("iat", json!(NOW + 60))]),
        edited(&[("nbf", json!(NOW + 60))]),
        edited(&[("sub", json!(long_subject))]),
        edited(&[("aud", json!([CLIENT, "other"])), ("azp", json!(CLIENT))]),
        edited(&[("azp", json!(CLIENT))]),
    ];
    for claims in accepted {
        assert!(
            verify(&token(&keys, "ES256", &claims), &set, &expected()).is_ok(),
            "{claims}"
        );
    }
}

#[test]
fn each_claim_check_fails_on_its_own() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let cases: Vec<(&str, Value)> = vec![
        ("iss", edited(&[("iss", json!("https://other.test"))])),
        ("iss", edited(&[("iss", json!(format!("{ISSUER}/")))])),
        ("iss", edited(&[("iss", Value::Null)])),
        ("iss", edited(&[("iss", json!(5))])),
        ("aud", edited(&[("aud", json!("other"))])),
        ("aud", edited(&[("aud", json!(["other", "third"]))])),
        ("aud", edited(&[("aud", json!([CLIENT, 3]))])),
        ("aud", edited(&[("aud", json!(7))])),
        ("aud", edited(&[("aud", Value::Null)])),
        ("azp", edited(&[("azp", json!("other"))])),
        ("azp", edited(&[("azp", json!(1))])),
        ("azp", edited(&[("aud", json!([CLIENT, "other"]))])),
        (
            "azp",
            edited(&[("aud", json!([CLIENT, "other"])), ("azp", json!("other"))]),
        ),
        ("exp", edited(&[("exp", json!(NOW - 60))])),
        ("exp", edited(&[("exp", Value::Null)])),
        ("exp", edited(&[("exp", json!("tomorrow"))])),
        ("exp", edited(&[("exp", json!(1_800_000_600.5))])),
        ("exp", edited(&[("exp", json!(-5))])),
        ("exp", edited(&[("exp", json!(u64::MAX))])),
        ("exp", edited(&[("exp", json!(1e300))])),
        ("iat", edited(&[("iat", Value::Null)])),
        ("iat", edited(&[("iat", json!(NOW + 61))])),
        ("iat", edited(&[("iat", json!(true))])),
        ("iat", edited(&[("iat", json!(-1))])),
        ("iat", edited(&[("iat", json!(1_800_000_000.0))])),
        ("nbf", edited(&[("nbf", json!(NOW + 61))])),
        ("nbf", edited(&[("nbf", json!("soon"))])),
        ("nbf", edited(&[("nbf", json!(-1))])),
        ("nonce", edited(&[("nonce", json!("other-nonce"))])),
        ("nonce", edited(&[("nonce", json!(""))])),
        ("nonce", edited(&[("nonce", Value::Null)])),
        ("nonce", edited(&[("nonce", json!(9))])),
        ("sub", edited(&[("sub", Value::Null)])),
        ("sub", edited(&[("sub", json!(""))])),
        ("sub", edited(&[("sub", json!("   \t"))])),
        ("sub", edited(&[("sub", json!("s".repeat(256)))])),
        ("sub", edited(&[("sub", json!(42))])),
    ];
    for (name, claims) in cases {
        let fault = fault_of(&token(&keys, "ES256", &claims), &set);
        assert_eq!(fault, Some(TokenFault::Claims(name)), "{claims}");
    }
}

#[test]
fn unsigned_and_foreign_algorithms_are_refused() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let payload = claims().to_string();
    let input = format!(
        "{}.{}",
        b64(header_text("none", Some(EC_KID)).as_bytes()),
        b64(payload.as_bytes())
    );
    let unsigned = format!("{input}.");
    let signed_none = format!("{input}.{}", b64(b"signature"));
    let public_point = hmac_token(&keys.point, &payload);
    let public_modulus = hmac_token(
        &URL_SAFE_NO_PAD.decode(TEST_ONLY_RSA_MODULUS).unwrap(),
        &payload,
    );
    let cross = [
        compact(
            &keys,
            "RS256",
            &header_text("RS256", Some(EC_KID)),
            &payload,
        ),
        compact(
            &keys,
            "ES256",
            &header_text("ES256", Some(RSA_KID)),
            &payload,
        ),
        compact(
            &keys,
            "PS256",
            &header_text("PS256", Some(RSA_KID)),
            &payload,
        ),
        compact(
            &keys,
            "ES256",
            &header_text("ES512", Some(EC_KID)),
            &payload,
        ),
        compact(&keys, "ES256", &header_text("", Some(EC_KID)), &payload),
    ];
    for token in [unsigned, signed_none, public_point, public_modulus]
        .iter()
        .chain(cross.iter())
    {
        assert_eq!(
            fault_of(token, &set),
            Some(TokenFault::Algorithm),
            "{token}"
        );
    }
}

/// An HS256 token signed with `secret`, which a naive verifier would accept with the public key.
fn hmac_token(secret: &[u8], payload: &str) -> String {
    let header = header_text("HS256", Some(EC_KID));
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let signature = hmac::sign(&key, input.as_bytes());
    format!("{input}.{}", b64(signature.as_ref()))
}

#[test]
fn a_key_must_fit_the_algorithm_and_its_own_alg() {
    let keys = Keys::new();
    let mut ec_as_rs = keys.ec_jwk(Some(EC_KID));
    ec_as_rs["alg"] = json!("RS256");
    let rs_token = token(&keys, "RS256", &claims());
    let es_token = token(&keys, "ES256", &claims());
    assert_eq!(
        fault_of(&rs_token, &key_set(&[rsa_jwk(Some(RSA_KID), "PS256")])),
        Some(TokenFault::Algorithm)
    );
    assert_eq!(
        fault_of(&es_token, &key_set(&[ec_as_rs])),
        Some(TokenFault::Algorithm)
    );
    assert_eq!(
        fault_of(&es_token, &key_set(&[rsa_jwk(Some(EC_KID), "RS256")])),
        Some(TokenFault::Algorithm)
    );
}

#[test]
fn key_selection_refuses_unknown_and_ambiguous_keys() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let other_kid = compact(
        &keys,
        "ES256",
        &header_text("ES256", Some("other")),
        &claims().to_string(),
    );
    let no_kid = compact(
        &keys,
        "ES256",
        &header_text("ES256", None),
        &claims().to_string(),
    );
    assert_eq!(fault_of(&other_kid, &set), Some(TokenFault::UnknownKey));
    assert_eq!(fault_of(&no_kid, &set), Some(TokenFault::UnknownKey));

    let twins = set_of_two_without_kid(&keys);
    assert_eq!(fault_of(&no_kid, &twins), Some(TokenFault::UnknownKey));

    let single = key_set(&[keys.ec_jwk(None)]);
    assert!(verify(&no_kid, &single, &expected()).is_ok());
    assert!(verify(
        &token(&keys, "ES256", &claims()),
        &key_set(&[keys.ec_jwk(Some(EC_KID))]),
        &expected()
    )
    .is_ok());
}

fn set_of_two_without_kid(keys: &Keys) -> KeySet {
    key_set(&[keys.ec_jwk(None), keys.ec_jwk(None)])
}

#[test]
fn a_key_for_another_use_is_not_usable() {
    let keys = Keys::new();
    let mut encryption = keys.ec_jwk(Some(EC_KID));
    encryption["use"] = json!("enc");
    let set = key_set(&[encryption]);
    assert!(!set.has(Some(EC_KID)));
    assert_eq!(
        fault_of(&token(&keys, "ES256", &claims()), &set),
        Some(TokenFault::UnknownKey)
    );
}

#[test]
fn key_sets_that_are_not_sound_are_refused_whole() {
    let keys = Keys::new();
    let duplicate =
        json!({ "keys": [keys.ec_jwk(Some("same")), keys.ec_jwk(Some("same"))] }).to_string();
    let hundred_and_one =
        json!({ "keys": (0..101).map(|_| keys.ec_jwk(None)).collect::<Vec<_>>() }).to_string();
    let hundred =
        json!({ "keys": (0..100).map(|_| keys.ec_jwk(None)).collect::<Vec<_>>() }).to_string();
    let huge = vec![b' '; 1 << 20];
    let refused: [&[u8]; 7] = [
        b"not json",
        b"{}",
        br#"{"keys": 5}"#,
        duplicate.as_bytes(),
        br#"{"keys":[],"keys":[]}"#,
        hundred_and_one.as_bytes(),
        &huge,
    ];
    for json in refused {
        assert!(KeySet::parse(json).is_none());
    }
    assert!(KeySet::parse(hundred.as_bytes()).is_some());
}

#[test]
fn unusable_keys_are_skipped() {
    let keys = Keys::new();
    let mut padded = keys.ec_jwk(Some("padded"));
    padded["x"] = json!(format!("{}=", padded["x"].as_str().unwrap()));
    let mut wrong_curve = keys.ec_jwk(Some("curve"));
    wrong_curve["crv"] = json!("P-384");
    let mut short_modulus = rsa_jwk(Some("short"), "RS256");
    short_modulus["n"] = json!(b64(&[0x80; 128]));
    let mut symmetric = keys.ec_jwk(Some("oct"));
    symmetric["kty"] = json!("oct");
    let set = key_set(&[padded, wrong_curve, short_modulus, symmetric]);
    for kid in ["padded", "curve", "short", "oct"] {
        assert!(!set.has(Some(kid)), "{kid}");
    }
}

#[test]
fn key_id_reads_the_header_only() {
    let keys = Keys::new();
    assert_eq!(
        key_id(&token(&keys, "ES256", &claims())).as_deref(),
        Some(EC_KID)
    );
    assert_eq!(key_id("a.b.c.d"), None);
    assert_eq!(
        key_id(&compact(&keys, "ES256", &header_text("ES256", None), "{}")),
        None
    );
    assert!(both_keys(&keys).has(Some(RSA_KID)));
    assert!(!both_keys(&keys).has(None));
}

/// Hostile tokens built around a good one: each must be refused with the fault given.
#[test]
fn malformed_tokens_are_refused() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let good = token(&keys, "ES256", &claims());
    let parts: Vec<&str> = good.split('.').collect();
    let (header, payload, signature) = (parts[0], parts[1], parts[2]);
    let cases: Vec<(String, TokenFault)> = vec![
        (String::new(), TokenFault::Malformed),
        ("a.b".to_owned(), TokenFault::Malformed),
        (format!("{good}.x"), TokenFault::Malformed),
        (format!("{header}.{payload}."), TokenFault::Signature),
        (format!("{good}="), TokenFault::Malformed),
        (format!(" {good}"), TokenFault::Malformed),
        (
            format!("{header}\n.{payload}.{signature}"),
            TokenFault::Malformed,
        ),
        (
            format!("{header}+.{payload}.{signature}"),
            TokenFault::Malformed,
        ),
        (
            format!("{header}/.{payload}.{signature}"),
            TokenFault::Malformed,
        ),
        (format!("{good}é"), TokenFault::Malformed),
        ("A".repeat(1 << 20), TokenFault::Malformed),
        (
            format!("{header}.{}", "A.".repeat(1 << 19)),
            TokenFault::Malformed,
        ),
    ];
    for (token, fault) in cases {
        assert_eq!(fault_of(&token, &set), Some(fault), "{token:.60}");
    }
}

/// Signed tokens whose JSON is wrong: each must be refused as malformed.
#[test]
fn malformed_json_is_refused() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let good_payload = claims().to_string();
    let good_header = header_text("ES256", Some(EC_KID));
    let duplicate_claim = good_payload.replacen('{', r#"{"sub":"other","#, 1);
    let nested_duplicate = r#"{"iss":"x","x":{"a":1,"a":2}}"#;
    let deep = format!("{{\"x\":{}1{}}}", "[".repeat(200), "]".repeat(200));
    let trailing = format!("{good_payload} x");
    let padded = edited(&[("pad", json!("p".repeat(70_000)))]).to_string();
    let headers = [
        r#"{"alg":"ES256","kid":"ec-key","alg":"RS256"}"#,
        r#"{"kid":"ec-key"}"#,
        r#"{"alg":5,"kid":"ec-key"}"#,
        r#"{"alg":"ES256","kid":7}"#,
        r#"{"alg":"ES256","kid":"ec-key","crit":["exp"]}"#,
        r#"{"alg":"ES256","kid":"ec-key","x":"#,
        "[]",
        "\"ES256\"",
    ];
    for header in headers {
        assert_eq!(
            fault_of(&compact(&keys, "ES256", header, &good_payload), &set),
            Some(TokenFault::Malformed),
            "{header}"
        );
    }
    let payloads = [
        duplicate_claim.as_str(),
        nested_duplicate,
        deep.as_str(),
        trailing.as_str(),
        padded.as_str(),
        "[1,2]",
        "{\"sub\":",
        "\"text\"",
    ];
    for payload in payloads {
        assert_eq!(
            fault_of(&compact(&keys, "ES256", &good_header, payload), &set),
            Some(TokenFault::Malformed),
            "{payload:.60}"
        );
    }
}

#[test]
fn tampering_breaks_the_signature() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let good = token(&keys, "ES256", &claims());
    let parts: Vec<&str> = good.split('.').collect();
    let other_payload = b64(edited(&[("sub", json!("someone-else"))])
        .to_string()
        .as_bytes());
    let swapped = format!("{}.{other_payload}.{}", parts[0], parts[2]);
    let stranger = Keys::new();
    let forged = token(&stranger, "ES256", &claims());
    let rs_short = {
        let rs = token(&keys, "RS256", &claims());
        let rs_parts: Vec<&str> = rs.split('.').collect();
        format!("{}.{}.{}", rs_parts[0], rs_parts[1], b64(&[1, 2, 3]))
    };
    for token in [flip_signature(&good), swapped, forged, rs_short] {
        assert_eq!(
            fault_of(&token, &set),
            Some(TokenFault::Signature),
            "{token:.60}"
        );
    }
}

#[test]
fn random_damage_never_verifies_and_never_panics() {
    let keys = Keys::new();
    let set = both_keys(&keys);
    let good = token(&keys, "ES256", &claims());
    let alphabet: &[u8] = b"ab.=-_ +/{}[]\":,0159";
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state >> 33
    };
    for _ in 0..3000 {
        let mut bytes = good.clone().into_bytes();
        let index = usize::try_from(next()).unwrap() % bytes.len();
        let replacement = alphabet[usize::try_from(next()).unwrap() % alphabet.len()];
        if bytes[index] == replacement {
            continue;
        }
        bytes[index] = replacement;
        let damaged = String::from_utf8(bytes).unwrap();
        assert!(verify(&damaged, &set, &expected()).is_err(), "{damaged}");
    }
    let mut noise = String::new();
    for _ in 0..3000 {
        noise.clear();
        for _ in 0..(next() % 80) {
            noise.push(char::from(
                alphabet[usize::try_from(next()).unwrap() % alphabet.len()],
            ));
        }
        assert!(verify(&noise, &set, &expected()).is_err());
    }
}
