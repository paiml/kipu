// SPDX-License-Identifier: Apache-2.0
//! Verification of `OpenID` Connect ID tokens: the signature against a key set, then the claims.
//!
//! Only RS256 and ES256 are accepted. Every function here is pure, and every malformed input
//! yields a [`TokenFault`] instead of a panic.

use std::collections::HashSet;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::csrf::constant_eq;

/// Longest token accepted, in bytes.
const MAX_TOKEN_BYTES: usize = 64 * 1024;
/// Most keys a key set may list.
const MAX_KEYS: usize = 100;
/// Tolerated difference between the clocks of the service and this server, in seconds.
const CLOCK_SKEW: i64 = 60;
/// Longest subject, in characters.
const MAX_SUBJECT_CHARS: usize = 255;
/// An RSA modulus of 2048 bits, without leading zero bytes.
const RSA_MIN_MODULUS_BYTES: usize = 256;
/// An RSA modulus of 8192 bits, without leading zero bytes.
const RSA_MAX_MODULUS_BYTES: usize = 1024;
/// One coordinate of a P-256 point.
const P256_COORDINATE_BYTES: usize = 32;
/// Marks an uncompressed elliptic curve point.
const UNCOMPRESSED_POINT: u8 = 0x04;

/// The claims of a verified token, as the JSON object the service sent.
pub(crate) type Claims = Map<String, Value>;

/// Why a token or a key set was refused. The name of a claim is the only detail that is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenFault {
    /// The token is not three base64url segments of JSON, or a header or claim is of the wrong form.
    Malformed,
    /// The algorithm is not RS256 or ES256, or it does not fit the key.
    Algorithm,
    /// No usable key carries the key id of the token, or the token has no key id and the set has
    /// not exactly one usable key.
    UnknownKey,
    /// The signature does not check out with the key.
    Signature,
    /// The claim named here is missing, of the wrong type, or breaks its rule.
    Claims(&'static str),
}

/// What the claims of a token must match.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expected<'a> {
    /// The issuer, compared byte by byte.
    pub issuer: &'a str,
    /// The client identifier that the token must name as its audience.
    pub client_id: &'a str,
    /// The nonce sent with the sign-in request, or `None` for a token that no request of a
    /// browser asked for.
    pub nonce: Option<&'a str>,
    /// The current time, in seconds since the Unix epoch.
    pub now: i64,
}

/// The public keys of a service, from its JSON Web Key Set.
#[derive(Debug)]
pub(crate) struct KeySet {
    keys: Vec<Key>,
}

/// One usable public key.
#[derive(Debug)]
struct Key {
    kid: Option<String>,
    alg: Option<String>,
    material: KeyMaterial,
}

/// The public numbers of a key, in the form that `ring` takes them.
#[derive(Debug)]
enum KeyMaterial {
    /// Modulus and exponent, big-endian, without leading zero bytes.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// An uncompressed P-256 point: `0x04`, then x and y.
    Ec { point: Vec<u8> },
}

/// The two algorithms this module verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Rs256,
    Es256,
}

impl Alg {
    /// The name of the algorithm in a token header.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
        }
    }

    /// The algorithm with this header name; any other name is refused.
    fn from_name(name: &str) -> Result<Self, TokenFault> {
        match name {
            "RS256" => Ok(Self::Rs256),
            "ES256" => Ok(Self::Es256),
            _ => Err(TokenFault::Algorithm),
        }
    }
}

/// A JSON value that refuses an object which names the same key twice.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

/// Builds the [`Value`] of one JSON value, checking every object on the way.
struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let Strict(value) = map.next_value()?;
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate key"));
            }
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Parses one JSON document, refusing duplicate keys in any object.
fn strict_json(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Strict>(bytes)
        .ok()
        .map(|strict| strict.0)
}

/// Parses one JSON object, as a token header or claim set.
fn parse_object(bytes: &[u8]) -> Result<Claims, TokenFault> {
    match strict_json(bytes) {
        Some(Value::Object(object)) => Ok(object),
        _ => Err(TokenFault::Malformed),
    }
}

impl KeySet {
    /// Reads a JSON Web Key Set. Keys that are not usable RSA or P-256 signing keys are skipped.
    /// Returns `None` when the document is not a key set, lists more than 100 keys, or names two
    /// keys with the same `kid`.
    #[must_use]
    pub(crate) fn parse(json: &[u8]) -> Option<Self> {
        let document = strict_json(json)?;
        let entries = document.get("keys")?.as_array()?;
        if entries.len() > MAX_KEYS {
            return None;
        }
        let keys: Vec<Key> = entries.iter().filter_map(parse_key).collect();
        if has_duplicate_kids(&keys) {
            return None;
        }
        Some(Self { keys })
    }

    /// Whether a token with this key id (or without one, when `None`) finds a key in the set.
    #[must_use]
    pub(crate) fn has(&self, kid: Option<&str>) -> bool {
        self.find(kid).is_some()
    }

    /// The key a token with this key id uses. Without a key id, only a set with one key works.
    fn find(&self, kid: Option<&str>) -> Option<&Key> {
        match kid {
            Some(kid) => self.keys.iter().find(|key| key.kid.as_deref() == Some(kid)),
            None => match self.keys.as_slice() {
                [only] => Some(only),
                _ => None,
            },
        }
    }
}

/// Whether two keys of the set name the same key id.
fn has_duplicate_kids(keys: &[Key]) -> bool {
    let mut seen = HashSet::new();
    keys.iter()
        .filter_map(|key| key.kid.as_deref())
        .any(|kid| !seen.insert(kid))
}

/// Reads one entry of a key set. `None` skips the entry.
fn parse_key(entry: &Value) -> Option<Key> {
    let object = entry.as_object()?;
    if object
        .get("use")
        .is_some_and(|usage| usage.as_str() != Some("sig"))
    {
        return None;
    }
    let kid = optional_text(object, "kid").ok()?;
    let alg = optional_text(object, "alg").ok()?;
    let material = match object.get("kty")?.as_str()? {
        "RSA" => rsa_material(object)?,
        "EC" => ec_material(object)?,
        _ => return None,
    };
    Some(Key { kid, alg, material })
}

/// The text of an optional member: `None` when it is absent, an error when it is not text.
fn optional_text(object: &Claims, name: &str) -> Result<Option<String>, TokenFault> {
    object
        .get(name)
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or(TokenFault::Malformed)
        })
        .transpose()
}

/// Decodes a base64url member of a key, strictly.
fn decode_member(object: &Claims, name: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(object.get(name)?.as_str()?).ok()
}

/// The modulus and exponent of an RSA key, when the modulus has 2048 to 8192 bits.
fn rsa_material(object: &Claims) -> Option<KeyMaterial> {
    let n: Vec<u8> = decode_member(object, "n")?
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();
    let e: Vec<u8> = decode_member(object, "e")?
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();
    if !(RSA_MIN_MODULUS_BYTES..=RSA_MAX_MODULUS_BYTES).contains(&n.len()) || e.is_empty() {
        return None;
    }
    Some(KeyMaterial::Rsa { n, e })
}

/// The point of a P-256 key.
fn ec_material(object: &Claims) -> Option<KeyMaterial> {
    if object.get("crv")?.as_str()? != "P-256" {
        return None;
    }
    let x = decode_member(object, "x")?;
    let y = decode_member(object, "y")?;
    if x.len() != P256_COORDINATE_BYTES || y.len() != P256_COORDINATE_BYTES {
        return None;
    }
    let point = std::iter::once(UNCOMPRESSED_POINT)
        .chain(x)
        .chain(y)
        .collect();
    Some(KeyMaterial::Ec { point })
}

/// The key id named by the header of a token, without any other check. `None` when there is none.
#[must_use]
pub(crate) fn key_id(token: &str) -> Option<String> {
    let segments = Segments::split(token).ok()?;
    let header = parse_object(&segments.header).ok()?;
    header.get("kid")?.as_str().map(str::to_owned)
}

/// Checks a token against the key set and the expected claims, and returns its claims.
pub(crate) fn verify(
    token: &str,
    keys: &KeySet,
    expected: &Expected<'_>,
) -> Result<Claims, TokenFault> {
    let segments = Segments::split(token)?;
    let header = parse_object(&segments.header)?;
    let (alg, kid) = read_header(&header)?;
    let key = keys.find(kid.as_deref()).ok_or(TokenFault::UnknownKey)?;
    check_signature(alg, key, segments.signing_input, &segments.signature)?;
    let claims = parse_object(&segments.payload)?;
    check_claims(&claims, expected)?;
    Ok(claims)
}

/// The algorithm and key id of a token header. Any `crit` header is refused, since no extension
/// is understood here.
fn read_header(header: &Claims) -> Result<(Alg, Option<String>), TokenFault> {
    if header.contains_key("crit") {
        return Err(TokenFault::Malformed);
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(TokenFault::Malformed)?;
    let kid = match header.get("kid") {
        None => None,
        Some(value) => Some(value.as_str().ok_or(TokenFault::Malformed)?.to_owned()),
    };
    Ok((Alg::from_name(alg)?, kid))
}

/// Checks the signature with a key, which must fit the algorithm and any `alg` it names.
fn check_signature(
    alg: Alg,
    key: &Key,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), TokenFault> {
    if key.alg.as_deref().is_some_and(|name| name != alg.name()) {
        return Err(TokenFault::Algorithm);
    }
    match (alg, &key.material) {
        (Alg::Rs256, KeyMaterial::Rsa { n, e }) => RsaPublicKeyComponents {
            n: n.as_slice(),
            e: e.as_slice(),
        }
        .verify(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            signing_input,
            signature,
        )
        .map_err(|_| TokenFault::Signature),
        (Alg::Es256, KeyMaterial::Ec { point }) => {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point.as_slice())
                .verify(signing_input, signature)
                .map_err(|_| TokenFault::Signature)
        }
        _ => Err(TokenFault::Algorithm),
    }
}

/// Checks the claims of a verified token, in a fixed order.
fn check_claims(claims: &Claims, expected: &Expected<'_>) -> Result<(), TokenFault> {
    if text_claim(claims, "iss")? != expected.issuer {
        return Err(TokenFault::Claims("iss"));
    }
    check_audience(claims, expected.client_id)?;
    check_times(claims, expected.now)?;
    if let Some(nonce) = expected.nonce {
        if !constant_eq(nonce, text_claim(claims, "nonce")?) {
            return Err(TokenFault::Claims("nonce"));
        }
    }
    check_subject(claims)
}

/// The audience holds the client, and `azp` names it when it is present or the audience has more
/// than one entry.
fn check_audience(claims: &Claims, client_id: &str) -> Result<(), TokenFault> {
    let audiences = audiences(claims)?;
    if !audiences.contains(&client_id) {
        return Err(TokenFault::Claims("aud"));
    }
    match claims.get("azp") {
        Some(azp) if azp.as_str() == Some(client_id) => Ok(()),
        Some(_) => Err(TokenFault::Claims("azp")),
        None if audiences.len() > 1 => Err(TokenFault::Claims("azp")),
        None => Ok(()),
    }
}

/// The audience as a list: a single text, or an array of texts.
fn audiences(claims: &Claims) -> Result<Vec<&str>, TokenFault> {
    match claims.get("aud") {
        Some(Value::String(single)) => Ok(vec![single.as_str()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().ok_or(TokenFault::Claims("aud")))
            .collect(),
        _ => Err(TokenFault::Claims("aud")),
    }
}

/// The expiry, the issue time and the not-before time.
fn check_times(claims: &Claims, now: i64) -> Result<(), TokenFault> {
    let limit = now.saturating_add(CLOCK_SKEW);
    if integer_claim(claims, "exp")? <= now.saturating_sub(CLOCK_SKEW) {
        return Err(TokenFault::Claims("exp"));
    }
    if integer_claim(claims, "iat")? > limit {
        return Err(TokenFault::Claims("iat"));
    }
    if claims.contains_key("nbf") && integer_claim(claims, "nbf")? > limit {
        return Err(TokenFault::Claims("nbf"));
    }
    Ok(())
}

/// The subject is text of 1 to 255 characters that is not blank.
fn check_subject(claims: &Claims) -> Result<(), TokenFault> {
    let subject = text_claim(claims, "sub")?;
    if subject.trim().is_empty() || subject.chars().count() > MAX_SUBJECT_CHARS {
        return Err(TokenFault::Claims("sub"));
    }
    Ok(())
}

/// A claim that must be text.
fn text_claim<'a>(claims: &'a Claims, name: &'static str) -> Result<&'a str, TokenFault> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .ok_or(TokenFault::Claims(name))
}

/// A claim that must be a whole number of seconds, not before the epoch and within 64 bits.
fn integer_claim(claims: &Claims, name: &'static str) -> Result<i64, TokenFault> {
    claims
        .get(name)
        .and_then(Value::as_i64)
        .filter(|seconds| *seconds >= 0)
        .ok_or(TokenFault::Claims(name))
}

/// The three segments of a compact token, decoded.
struct Segments<'a> {
    /// The header and payload segments with their dot, as the signature covers them.
    signing_input: &'a [u8],
    header: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl<'a> Segments<'a> {
    /// Splits a token into its three segments. Exactly three base64url segments are accepted; an
    /// empty signature is left for the algorithm and signature checks to refuse.
    fn split(token: &'a str) -> Result<Self, TokenFault> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(TokenFault::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenFault::Malformed);
        };
        let signing_input = token
            .as_bytes()
            .get(..header.len() + 1 + payload.len())
            .ok_or(TokenFault::Malformed)?;
        Ok(Self {
            signing_input,
            header: decode_segment(header)?,
            payload: decode_segment(payload)?,
            signature: decode_segment(signature)?,
        })
    }
}

/// Decodes one segment of a token: base64url without padding, nothing else.
fn decode_segment(segment: &str) -> Result<Vec<u8>, TokenFault> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| TokenFault::Malformed)
}
