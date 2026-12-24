// SPDX-License-Identifier: Apache-2.0
use proptest::prelude::*;
use serde_json::{json, Value};

use super::*;

const SHA256: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const BLAKE3: &str = "blake3:1111111111111111111111111111111111111111111111111111111111111111";

fn read(value: &Value) -> Provenance {
    Provenance::from_value(value)
}

fn other(key: &str, json_text: &str) -> (String, String) {
    (key.to_owned(), json_text.to_owned())
}

#[test]
fn value_that_is_not_an_object_gives_an_empty_provenance() {
    let values = [
        json!(null),
        json!(true),
        json!(42),
        json!("builder"),
        json!(["builder", "x"]),
    ];
    for value in &values {
        assert_eq!(read(value), Provenance::default(), "{value}");
    }
}

#[test]
fn empty_object_gives_an_empty_provenance() {
    assert_eq!(read(&json!({})), Provenance::default());
}

#[test]
fn builder_text_is_kept() {
    let provenance = read(&json!({"builder": "kipu-train 0.3"}));
    assert_eq!(provenance.builder.as_deref(), Some("kipu-train 0.3"));
    assert_eq!(provenance.other, Vec::<(String, String)>::new());
}

#[test]
fn builder_of_another_type_is_shown_as_other() {
    let provenance = read(&json!({"builder": 7}));
    assert_eq!(provenance.builder, None);
    assert_eq!(provenance.other, vec![other("builder", "7")]);
    let provenance = read(&json!({"builder": null}));
    assert_eq!(provenance.other, vec![other("builder", "null")]);
    let provenance = read(&json!({"builder": ["a"]}));
    assert_eq!(provenance.other, vec![other("builder", "[\"a\"]")]);
}

#[test]
fn base_model_text_is_a_one_item_list() {
    let provenance = read(&json!({"base_models": "ns/base@v1"}));
    assert_eq!(provenance.base_models, vec!["ns/base@v1".to_owned()]);
    assert_eq!(provenance.other, Vec::<(String, String)>::new());
}

#[test]
fn base_model_list_of_text_is_kept_in_order() {
    let provenance = read(&json!({"base_models": ["a/one", "b/two@rev"]}));
    assert_eq!(
        provenance.base_models,
        vec!["a/one".to_owned(), "b/two@rev".to_owned()]
    );
    let empty = read(&json!({"base_models": []}));
    assert_eq!(empty.base_models, Vec::<String>::new());
    assert_eq!(empty.other, Vec::<(String, String)>::new());
}

#[test]
fn list_with_a_non_text_item_is_shown_as_other() {
    let mixed = read(&json!({"base_models": ["a/one", 2]}));
    assert_eq!(mixed.base_models, Vec::<String>::new());
    assert_eq!(mixed.other, vec![other("base_models", "[\"a/one\",2]")]);
    let nested = read(&json!({"datasets": [["x"]]}));
    assert_eq!(nested.datasets, Vec::<String>::new());
    assert_eq!(nested.other, vec![other("datasets", "[[\"x\"]]")]);
    let number = read(&json!({"datasets": 3}));
    assert_eq!(number.other, vec![other("datasets", "3")]);
}

#[test]
fn datasets_follow_the_same_rules() {
    let provenance = read(&json!({"datasets": ["d/one", "d/two"]}));
    assert_eq!(
        provenance.datasets,
        vec!["d/one".to_owned(), "d/two".to_owned()]
    );
    let single = read(&json!({"datasets": "d/one"}));
    assert_eq!(single.datasets, vec!["d/one".to_owned()]);
}

#[test]
fn training_config_digest_is_kept_for_sha256_and_blake3() {
    let sha = read(&json!({"training_config": SHA256}));
    assert_eq!(sha.training_config.as_deref(), Some(SHA256));
    let blake = read(&json!({"training_config": BLAKE3}));
    assert_eq!(blake.training_config.as_deref(), Some(BLAKE3));
    assert_eq!(blake.other, Vec::<(String, String)>::new());
}

#[test]
fn training_config_that_is_not_a_digest_is_shown_as_other() {
    let cases = [
        json!("md5:0000"),
        json!("sha256:short"),
        json!("sha256:ABCDEF0000000000000000000000000000000000000000000000000000000000"),
        json!("just some words"),
        json!(12),
    ];
    for value in cases {
        let provenance = read(&json!({ "training_config": value }));
        assert_eq!(provenance.training_config, None, "{value}");
        assert_eq!(
            provenance.other,
            vec![other("training_config", &value.to_string())]
        );
    }
}

#[test]
fn unknown_keys_are_kept_as_compact_json() {
    let provenance = read(&json!({"framework": {"name": "x", "tags": [1, 2]}, "epochs": 3}));
    assert_eq!(provenance.builder, None);
    assert_eq!(
        provenance.other,
        vec![
            other("epochs", "3"),
            other("framework", "{\"name\":\"x\",\"tags\":[1,2]}"),
        ]
    );
}

#[test]
fn all_fields_together() {
    let provenance = read(&json!({
        "builder": "tool",
        "base_models": ["a/one@r1"],
        "datasets": ["d/one"],
        "training_config": BLAKE3,
        "license_note": "see card"
    }));
    assert_eq!(provenance.builder.as_deref(), Some("tool"));
    assert_eq!(provenance.base_models, vec!["a/one@r1".to_owned()]);
    assert_eq!(provenance.datasets, vec!["d/one".to_owned()]);
    assert_eq!(provenance.training_config.as_deref(), Some(BLAKE3));
    assert_eq!(
        provenance.other,
        vec![other("license_note", "\"see card\"")]
    );
}

#[test]
fn repeated_key_keeps_its_last_value() {
    let value: Value =
        serde_json::from_str(r#"{"builder": "first", "builder": "second"}"#).expect("valid JSON");
    assert_eq!(read(&value).builder.as_deref(), Some("second"));
}

#[test]
fn lists_keep_at_most_100_items() {
    let items: Vec<String> = (0..150).map(|index| format!("ns/model-{index}")).collect();
    let provenance = read(&json!({ "base_models": items, "datasets": items }));
    assert_eq!(provenance.base_models.len(), LIST_ITEMS);
    assert_eq!(provenance.base_models[0], "ns/model-0");
    assert_eq!(provenance.datasets.len(), LIST_ITEMS);
}

#[test]
fn other_entries_keep_at_most_100_items() {
    let mut object = serde_json::Map::new();
    for index in 0..150 {
        object.insert(format!("key-{index:03}"), json!(index));
    }
    let provenance = read(&Value::Object(object));
    assert_eq!(provenance.other.len(), LIST_ITEMS);
}

#[test]
fn texts_are_cut_to_500_characters() {
    let long: String = "é".repeat(600);
    let provenance = read(&json!({ "builder": long, "base_models": [long] }));
    let builder = provenance.builder.expect("builder kept");
    assert_eq!(builder.chars().count(), TEXT_CHARS);
    assert_eq!(provenance.base_models[0].chars().count(), TEXT_CHARS);
}

#[test]
fn other_values_are_cut_to_500_characters() {
    let long: String = "x".repeat(2000);
    let provenance = read(&json!({ "notes": long }));
    let (key, text) = provenance.other.first().expect("one entry");
    assert_eq!(key, "notes");
    assert_eq!(text.chars().count(), TEXT_CHARS);
    assert!(text.starts_with("\"xxx"));
}

#[test]
fn very_long_key_is_cut_too() {
    let key = "k".repeat(700);
    let provenance = read(&json!({ key: 1 }));
    let (stored, _) = provenance.other.first().expect("one entry");
    assert_eq!(stored.chars().count(), TEXT_CHARS);
}

proptest! {
    #[test]
    fn builder_is_always_a_prefix_of_the_input(text in ".*") {
        let provenance = read(&json!({ "builder": text.clone() }));
        let builder = provenance.builder.expect("text is always kept");
        prop_assert!(text.starts_with(&builder));
        prop_assert!(builder.chars().count() <= TEXT_CHARS);
    }

    #[test]
    fn any_object_of_scalars_reads_without_panic(
        keys in proptest::collection::vec(".{0,20}", 0..30),
        number in any::<i64>(),
    ) {
        let mut object = serde_json::Map::new();
        for key in keys {
            object.insert(key, json!(number));
        }
        let provenance = read(&Value::Object(object));
        prop_assert!(provenance.other.len() <= LIST_ITEMS);
    }
}
