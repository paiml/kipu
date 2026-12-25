// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the parent module.

use std::collections::HashSet;

use proptest::prelude::*;
use serde_json::json;

use super::*;

const AUTHOR: &str = "acct_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11";
const TS: &str = "2026-12-15T10:11:00Z";

fn account() -> EntityId {
    AUTHOR.parse().unwrap()
}

fn digest_text(c: char) -> String {
    c.to_string().repeat(64)
}

/// Canonical text of one file entry.
fn entry_text(path: &str, size: &str) -> String {
    format!(
        r#"{{"blake3":"{}","mode":"file","path":"{path}","sha256":"{}","size":{size}}}"#,
        digest_text('1'),
        digest_text('2')
    )
}

/// Canonical text of a manifest holding the given canonical entries.
fn doc(created_at: &str, entries: &[String]) -> String {
    format!(
        r#"{{"author":"{AUTHOR}","created_at":"{created_at}","entries":[{}],"format":1,"message":"m","parents":[]}}"#,
        entries.join(",")
    )
}

/// Canonical text of an empty manifest that carries `provenance` as given.
fn with_provenance_text(provenance: &str) -> String {
    format!(
        r#"{{"author":"{AUTHOR}","created_at":"{TS}","entries":[],"format":1,"message":"m","parents":[],"provenance":{provenance}}}"#
    )
}

fn parse(text: &str) -> Result<Manifest> {
    Manifest::from_canonical_bytes(text.as_bytes())
}

/// The refusal reason, failing the test if the input was accepted or failed differently.
fn reason(result: Result<Manifest>) -> String {
    match result {
        Err(CoreError::ManifestNotCanonical(reason)) => reason,
        other => panic!("expected ManifestNotCanonical, got {other:?}"),
    }
}

fn file(path: &str, size: u64) -> Entry {
    Entry {
        path: path.to_owned(),
        blake3: Digest::new(Algorithm::Blake3, [1; 32]),
        sha256: Digest::new(Algorithm::Sha256, [2; 32]),
        size,
        mode: Mode::File,
    }
}

fn manifest(entries: Vec<Entry>) -> Manifest {
    Manifest {
        format: 1,
        author: account(),
        created_at: TS.to_owned(),
        entries,
        message: "m".to_owned(),
        parents: vec![],
        provenance: None,
    }
}

#[test]
fn spec_example_round_trips() {
    let (b1, b2) = ("9f2c".repeat(16), "c07d".repeat(16));
    let (s1, s2) = ("41ab".repeat(16), "e5b1".repeat(16));
    let (parent, base) = ("5d0a".repeat(16), "77e1".repeat(16));
    let canonical = format!(
        r#"{{"author":"{AUTHOR}","created_at":"{TS}","entries":[{{"blake3":"{b1}","mode":"file","path":"config.json","sha256":"{s1}","size":612}},{{"blake3":"{b2}","mode":"file","path":"model.apr","sha256":"{s2}","size":4831838208}}],"format":1,"message":"Add quantized weights","parents":["blake3:{parent}"],"provenance":{{"base_models":["acme/base@blake3:{base}"],"builder":"apr 0.40.0"}}}}"#
    );
    let manifest = parse(&canonical).unwrap();
    assert_eq!(manifest.entries.len(), 2);
    assert_eq!(manifest.entries[1].size, 4_831_838_208);
    assert_eq!(manifest.to_canonical_bytes().unwrap(), canonical.as_bytes());
    assert_eq!(
        manifest.revision_id().unwrap(),
        Digest::blake3_of(canonical.as_bytes())
    );

    let value: Value = serde_json::from_str(&canonical).unwrap();
    let pretty = serde_json::to_string_pretty(&value).unwrap();
    assert_eq!(Manifest::from_value(value).unwrap(), manifest);
    assert_eq!(
        Manifest::from_value(serde_json::from_str(&pretty).unwrap()).unwrap(),
        manifest
    );
}

#[test]
fn encoding_twice_gives_identical_bytes() {
    let m = manifest(vec![file("b", 2), file("a", 1)]);
    let first = m.to_canonical_bytes().unwrap();
    assert_eq!(first, m.to_canonical_bytes().unwrap());
    let decoded = Manifest::from_canonical_bytes(&first).unwrap();
    assert_eq!(decoded.to_canonical_bytes().unwrap(), first);
}

#[test]
fn entry_order_does_not_change_bytes_or_revision_id() {
    let forward = manifest(vec![file("a", 1), file("b/c", 2), file("b.txt", 3)]);
    let backward = manifest(vec![file("b.txt", 3), file("b/c", 2), file("a", 1)]);
    assert_eq!(
        forward.to_canonical_bytes().unwrap(),
        backward.to_canonical_bytes().unwrap()
    );
    assert_eq!(
        forward.revision_id().unwrap(),
        backward.revision_id().unwrap()
    );

    let bytes = forward.to_canonical_bytes().unwrap();
    let decoded = Manifest::from_canonical_bytes(&bytes).unwrap();
    let paths: Vec<&str> = decoded.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["a", "b.txt", "b/c"]);

    let mut changed = backward.clone();
    changed.message = "other".to_owned();
    assert_ne!(
        changed.revision_id().unwrap(),
        forward.revision_id().unwrap()
    );
}

#[test]
fn known_answer_bytes_for_small_manifest() {
    let mut entry = file("bin/run", 3);
    entry.mode = Mode::Exec;
    entry.blake3 = Digest::new(Algorithm::Blake3, [0xaa; 32]);
    entry.sha256 = Digest::new(Algorithm::Sha256, [0xbb; 32]);
    let mut m = manifest(vec![entry]);
    m.message = "kat".to_owned();
    let expected = concat!(
        r#"{"author":"acct_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11","created_at":"2026-12-15T10:11:00Z","#,
        r#""entries":[{"blake3":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
        r#""mode":"exec","path":"bin/run","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":3}],"#,
        r#""format":1,"message":"kat","parents":[]}"#
    );
    assert_eq!(m.to_canonical_bytes().unwrap(), expected.as_bytes());
    assert_eq!(parse(expected).unwrap(), m);
}

#[test]
fn non_canonical_spellings_are_refused() {
    let canonical = doc(TS, &[entry_text("a", "1")]);
    let reordered = format!(
        r#"{{"format":1,"author":"{AUTHOR}","created_at":"{TS}","entries":[{}],"message":"m","parents":[]}}"#,
        entry_text("a", "1")
    );
    let escaped = canonical.replace("\"message\":\"m\"", "\"message\":\"\\u006d\"");
    assert_ne!(escaped, canonical);
    let value: Value = serde_json::from_str(&canonical).unwrap();
    let cases = [
        ("leading space", format!(" {canonical}")),
        ("trailing newline", format!("{canonical}\n")),
        ("byte order mark", format!("\u{feff}{canonical}")),
        (
            "pretty printed",
            serde_json::to_string_pretty(&value).unwrap(),
        ),
        ("keys reordered", reordered),
        ("unnecessary escape", escaped),
    ];
    for (name, text) in cases {
        assert!(parse(&text).is_err(), "{name} was accepted");
    }
    assert!(parse(&canonical).is_ok());
}

#[test]
fn duplicate_object_keys_are_refused() {
    let text = format!(
        r#"{{"author":"{AUTHOR}","created_at":"{TS}","entries":[],"format":1,"format":1,"message":"m","parents":[]}}"#
    );
    assert!(reason(parse(&text)).contains("canonical"));
}

#[test]
fn floats_are_refused_in_entries_and_provenance() {
    for size in ["1.0", "1e3", "0.5"] {
        let text = doc(TS, &[entry_text("a", size)]);
        assert!(parse(&text).is_err(), "size {size} was accepted");
    }
    let text = with_provenance_text(r#"{"score":1.5}"#);
    assert!(reason(parse(&text)).contains("float"));
    let text = with_provenance_text(r#"{"scores":[0.25]}"#);
    assert!(parse(&text).is_err());

    let mut m = manifest(vec![]);
    m.provenance = Some(json!({"score": 1.5}));
    assert!(m.to_canonical_bytes().is_err());
}

#[test]
fn integers_must_stay_below_two_to_the_53() {
    assert!(parse(&doc(TS, &[entry_text("a", "9007199254740991")])).is_ok());
    for size in ["9007199254740992", "18446744073709551616", "-1", "-0"] {
        let text = doc(TS, &[entry_text("a", size)]);
        assert!(parse(&text).is_err(), "size {size} was accepted");
    }
    let at_limit = with_provenance_text(r#"{"n":9007199254740991}"#);
    assert!(parse(&at_limit).is_ok());
    let over = with_provenance_text(r#"{"n":9007199254740992}"#);
    assert!(reason(parse(&over)).contains("2^53"));
}

#[test]
fn duplicate_path_is_refused() {
    let text = doc(TS, &[entry_text("a", "1"), entry_text("a", "2")]);
    assert!(reason(parse(&text)).contains("duplicate path"));
    let value: Value = serde_json::from_str(&text).unwrap();
    assert!(Manifest::from_value(value).is_err());
}

#[test]
fn unsorted_entries_are_refused_but_from_value_sorts_them() {
    let text = doc(TS, &[entry_text("b", "2"), entry_text("a", "1")]);
    assert!(reason(parse(&text)).contains("not sorted"));

    let value: Value = serde_json::from_str(&text).unwrap();
    let sorted = Manifest::from_value(value).unwrap();
    let expected = doc(TS, &[entry_text("a", "1"), entry_text("b", "2")]);
    assert_eq!(sorted.to_canonical_bytes().unwrap(), expected.as_bytes());
}

#[test]
fn from_value_refuses_unknown_keys_and_bad_timestamps() {
    let extra = format!(
        r#"{{"author":"{AUTHOR}","created_at":"{TS}","entries":[],"extra":true,"format":1,"message":"m","parents":[]}}"#
    );
    let value: Value = serde_json::from_str(&extra).unwrap();
    assert!(Manifest::from_value(value).is_err());

    let value: Value = serde_json::from_str(&doc("yesterday", &[])).unwrap();
    assert!(Manifest::from_value(value).is_err());
}

#[test]
fn unknown_top_level_key_is_refused() {
    let text = format!(
        r#"{{"author":"{AUTHOR}","created_at":"{TS}","entries":[],"extra":true,"format":1,"message":"m","parents":[]}}"#
    );
    assert!(reason(parse(&text)).contains("unknown field"));
}

#[test]
fn unknown_entry_key_is_refused() {
    let entry = entry_text("a", "1").replace("\"size\":1", "\"size\":1,\"extra\":1");
    assert!(reason(parse(&doc(TS, &[entry]))).contains("unknown field"));
}

#[test]
fn bad_created_at_is_refused() {
    assert!(parse(&doc(TS, &[])).is_ok());
    let cases = [
        "2026-12-15T10:11:00+00:00",
        "2026-12-15T10:11Z",
        "2026-12-15T10:11:00.000Z",
        "2026-12-15 10:11:00Z",
        "2026-12-15t10:11:00z",
        "2026-02-30T10:11:00Z",
        "2026-12-15T24:00:00Z",
        "2026-12-15T10:11:60Z",
        "+10000-01-01T00:00:00Z",
        "-0001-01-01T00:00:00Z",
        "10000-01-01T00:00:00Z",
        "",
        "not a time",
    ];
    for created_at in cases {
        assert!(
            parse(&doc(created_at, &[])).is_err(),
            "{created_at:?} was accepted"
        );
    }
}

#[test]
fn format_must_be_one() {
    for format in ["2", "0", "1.0", "\"1\""] {
        let text = doc(TS, &[]).replace("\"format\":1", &format!("\"format\":{format}"));
        assert!(parse(&text).is_err(), "format {format} was accepted");
    }
}

#[test]
fn bad_digests_and_modes_are_refused() {
    let blake3_key = format!("\"blake3\":\"{}\"", digest_text('1'));
    let cases = [
        (
            "uppercase blake3",
            entry_text("a", "1").replace(&digest_text('1'), &"A".repeat(64)),
        ),
        (
            "prefixed blake3",
            entry_text("a", "1").replace(
                &blake3_key,
                &format!("\"blake3\":\"blake3:{}\"", digest_text('1')),
            ),
        ),
        (
            "short sha256",
            entry_text("a", "1").replace(&digest_text('2'), &"2".repeat(63)),
        ),
        (
            "symlink mode",
            entry_text("a", "1").replace("\"mode\":\"file\"", "\"mode\":\"symlink\""),
        ),
        (
            "missing size",
            entry_text("a", "1").replace(",\"size\":1", ""),
        ),
    ];
    for (name, entry) in cases {
        assert!(parse(&doc(TS, &[entry])).is_err(), "{name} was accepted");
    }
    let exec = entry_text("a", "1").replace("\"mode\":\"file\"", "\"mode\":\"exec\"");
    assert!(parse(&doc(TS, &[exec])).is_ok());
}

#[test]
fn parents_are_prefixed_blake3_digests() {
    let with_parents = |parents: String| {
        format!(
            r#"{{"author":"{AUTHOR}","created_at":"{TS}","entries":[],"format":1,"message":"m","parents":[{parents}]}}"#
        )
    };
    let good = format!("\"blake3:{}\"", digest_text('3'));
    assert!(parse(&with_parents(good)).is_ok());
    for bad in [
        format!("\"sha256:{}\"", digest_text('3')),
        format!("\"md5:{}\"", digest_text('3')),
        format!("\"{}\"", digest_text('3')),
    ] {
        assert!(
            parse(&with_parents(bad.clone())).is_err(),
            "{bad} was accepted"
        );
    }
}

#[test]
fn author_must_be_an_account() {
    let org = format!("org_{}", &AUTHOR[5..]);
    let text = doc(TS, &[]).replace(AUTHOR, &org);
    assert!(parse(&text).is_err());
    let text = doc(TS, &[]).replace(AUTHOR, "acct_not-a-uuid");
    assert!(parse(&text).is_err());
}

#[test]
fn invalid_paths_are_refused() {
    let long = "a".repeat(1025);
    for path in [
        "../escape",
        "/absolute",
        "a//b",
        "a/",
        "a/./b",
        "a/../b",
        "",
        r"a\u0001b",
        "e\u{301}",
    ] {
        let text = doc(TS, &[entry_text(path, "1")]);
        assert!(parse(&text).is_err(), "path {path:?} was accepted");
    }
    assert!(parse(&doc(TS, &[entry_text(&long, "1")])).is_err());
    assert!(parse(&doc(TS, &[entry_text("model.apr", "1")])).is_ok());
}

#[test]
fn provenance_is_capped_at_64_kib_canonical() {
    let fits = json!({"s": "a".repeat(65_528)});
    let mut out = String::new();
    write_value(&fits, &mut out).unwrap();
    assert_eq!(out.len(), 65_536);

    let mut m = manifest(vec![]);
    m.provenance = Some(fits);
    assert!(m.to_canonical_bytes().is_ok());
    m.provenance = Some(json!({"s": "a".repeat(65_529)}));
    let err = m.to_canonical_bytes().unwrap_err();
    assert!(err.to_string().contains("provenance"), "{err}");
}

/// Found by `fuzz_manifest_structured`: a `null` provenance encoded fine and then could not be read
/// back, because the reader takes `null` for an absent key.
#[test]
fn null_provenance_is_refused_when_encoding_and_dropped_by_from_value() {
    let mut m = manifest(vec![]);
    m.provenance = Some(Value::Null);
    let err = m.to_canonical_bytes().unwrap_err();
    assert!(err.to_string().contains("provenance"), "{err}");

    m.provenance = None;
    let bytes = m.to_canonical_bytes().unwrap();
    let with_null = String::from_utf8(bytes)
        .unwrap()
        .replace('}', ",\"provenance\":null}");
    let value: Value = serde_json::from_str(&with_null).unwrap();
    assert_eq!(Manifest::from_value(value).unwrap().provenance, None);
}

/// Stored manifests with a reserved key that the reader takes stay loadable, with the same bytes.
#[test]
fn a_stored_manifest_with_a_reserved_key_still_loads() {
    let text = with_provenance_text(r#"{"$serde_json::private::foo":1}"#);
    let loaded = parse(&text).unwrap();
    assert_eq!(loaded.to_canonical_bytes().unwrap(), text.as_bytes());
}

/// Found by `fuzz_manifest_structured`: a key that `serde_json` reads as a marker was written and
/// then not read back. A new manifest may not use any key with that prefix.
#[test]
fn a_new_manifest_with_a_reserved_key_is_refused() {
    let mut value: Value = serde_json::from_str(&with_provenance_text("{}")).unwrap();
    for key in [
        "$serde_json::private::RawValue",
        "$serde_json::private::foo",
    ] {
        value["provenance"] = json!({"a": [{ key: "{}" }]});
        let why = reason(Manifest::from_value(value.clone()));
        assert!(why.contains("provenance"), "{why}");
    }
}

/// The derived reader also takes a manifest spelled as an array, in the order of the fields.
#[test]
fn a_new_manifest_spelled_as_an_array_is_checked_too() {
    let spelled = |provenance: Value| json!([1, AUTHOR, TS, [], "m", [], provenance]);
    assert!(Manifest::from_value(spelled(json!({"a": 1}))).is_ok());
    let marked = spelled(json!({"$serde_json::private::foo": 1}));
    let why = reason(Manifest::from_value(marked));
    assert!(why.contains("provenance"), "{why}");
}

/// The reader stops at 128 levels, and the manifest itself is one of them.
#[test]
fn provenance_too_deep_to_read_back_is_refused_on_writing() {
    let nested = |levels: usize| (0..levels).fold(json!(1), |inner, _| Value::Array(vec![inner]));
    let mut m = manifest(vec![]);
    m.provenance = Some(nested(126));
    assert!(m.to_canonical_bytes().is_ok());
    m.provenance = Some(nested(127));
    assert!(m.to_canonical_bytes().is_err());
}

#[test]
fn signature_is_ed25519_over_a_key_id() {
    let good =
        r#"{"alg":"ed25519","key_id":"key_0194f3b0-6d2e-7f10-a3c4-8e5b9d7c1f22","sig":"MEUCIQ"}"#;
    let sig: Signature = serde_json::from_str(good).unwrap();
    assert_eq!(
        sig.key_id.to_string(),
        "key_0194f3b0-6d2e-7f10-a3c4-8e5b9d7c1f22"
    );
    assert_eq!(
        serde_json::to_value(&sig).unwrap(),
        serde_json::from_str::<Value>(good).unwrap()
    );
    let bad = [
        good.replace("ed25519", "rsa"),
        good.replace("key_0194", "acct_0194"),
        good.replace("\"sig\":\"MEUCIQ\"", "\"sig\":\"MEUCIQ\",\"extra\":1"),
    ];
    for text in bad {
        assert!(
            serde_json::from_str::<Signature>(&text).is_err(),
            "{text} was accepted"
        );
    }
}

#[test]
fn object_keys_sort_by_utf16_code_unit() {
    let value = json!({"\u{1F600}": 1, "\u{FFFD}": 2, "中": 3, "é": 4, "z": 5});
    let mut out = String::new();
    write_value(&value, &mut out).unwrap();
    assert_eq!(
        out,
        "{\"z\":5,\"é\":4,\"中\":3,\"\u{1F600}\":1,\"\u{FFFD}\":2}"
    );

    let mut m = manifest(vec![]);
    m.provenance = Some(value);
    let bytes = m.to_canonical_bytes().unwrap();
    assert_eq!(Manifest::from_canonical_bytes(&bytes).unwrap(), m);
}

#[test]
fn strings_use_rfc_8785_escapes() {
    let value = json!("q\" b\\ \u{8}\t\n\u{c}\r \u{1}\u{1f} \u{7f} \u{2028} é 😀");
    let mut out = String::new();
    write_value(&value, &mut out).unwrap();
    assert_eq!(
        out,
        "\"q\\\" b\\\\ \\b\\t\\n\\f\\r \\u0001\\u001f \u{7f} \u{2028} é 😀\""
    );
}

fn arb_entry() -> impl Strategy<Value = Entry> {
    (
        "[a-z0-9]{1,8}(/[a-z0-9]{1,8}){0,3}",
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        0..=MAX_INTEGER,
        any::<bool>(),
    )
        .prop_map(|(path, b3, s256, size, exec)| Entry {
            path,
            blake3: Digest::new(Algorithm::Blake3, b3),
            sha256: Digest::new(Algorithm::Sha256, s256),
            size,
            mode: if exec { Mode::Exec } else { Mode::File },
        })
}

/// Entries in shuffled order with unique paths.
fn arb_entries() -> impl Strategy<Value = Vec<Entry>> {
    proptest::collection::vec((any::<u64>(), arb_entry()), 0..12).prop_map(|mut keyed| {
        keyed.sort_by_key(|(key, _)| *key);
        let mut seen = HashSet::new();
        keyed
            .into_iter()
            .map(|(_, entry)| entry)
            .filter(|entry| seen.insert(entry.path.clone()))
            .collect()
    })
}

proptest! {
    #[test]
    fn shuffled_entries_round_trip_and_share_a_revision_id(
        entries in arb_entries(),
        message in any::<String>(),
    ) {
        let mut sorted_entries = entries.clone();
        sorted_entries.sort_by(|a, b| a.path.cmp(&b.path));
        let mut shuffled = manifest(entries);
        shuffled.message = message.clone();
        let mut sorted = manifest(sorted_entries);
        sorted.message = message;
        shuffled.provenance = Some(json!({"k": 9_007_199_254_740_991u64, "é": [true, null]}));
        sorted.provenance = shuffled.provenance.clone();

        let bytes = shuffled.to_canonical_bytes().unwrap();
        prop_assert_eq!(shuffled.revision_id().unwrap(), sorted.revision_id().unwrap());
        let decoded = Manifest::from_canonical_bytes(&bytes).unwrap();
        prop_assert_eq!(decoded.to_canonical_bytes().unwrap(), bytes.clone());
        prop_assert_eq!(&decoded, &sorted);
        let again = Manifest::from_value(serde_json::from_slice(&bytes).unwrap()).unwrap();
        prop_assert_eq!(again.to_canonical_bytes().unwrap(), bytes);
    }
}
