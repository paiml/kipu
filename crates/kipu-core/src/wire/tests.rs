// SPDX-License-Identifier: Apache-2.0
use serde_json::json;

use super::*;

fn b3(byte: u8) -> Digest {
    Digest::blake3_of(&[byte])
}

fn sha(byte: u8) -> Digest {
    Digest::sha256_of(&[byte])
}

#[test]
fn create_model_without_storage_leaves_the_key_out() {
    let body = CreateModelRequest {
        namespace: "ada".to_owned(),
        name: "bert".to_owned(),
        visibility: None,
        storage: None,
    };
    let value = serde_json::to_value(&body).unwrap();
    assert!(value.get("storage").is_none(), "{value}");
}

#[test]
fn create_model_json_from_before_storage_still_parses() {
    let old = json!({"namespace": "ada", "name": "bert", "visibility": "public"});
    let parsed: CreateModelRequest = serde_json::from_value(old).unwrap();
    assert_eq!(parsed.storage, None);
    assert_eq!(parsed.visibility.as_deref(), Some("public"));
}

#[test]
fn create_model_storage_round_trips_when_given() {
    let body = CreateModelRequest {
        namespace: "ada".to_owned(),
        name: "bert".to_owned(),
        visibility: None,
        storage: Some("archive".to_owned()),
    };
    let value = serde_json::to_value(&body).unwrap();
    assert_eq!(value["storage"], "archive");
    assert_eq!(
        serde_json::from_value::<CreateModelRequest>(value).unwrap(),
        body
    );
}

#[test]
fn file_declarations_use_bare_hex() {
    let decl = FileDecl {
        path: "model.apr".to_owned(),
        size: 7,
        blake3: b3(1),
        sha256: sha(1),
    };
    let value = serde_json::to_value(&decl).unwrap();
    assert_eq!(value["blake3"], b3(1).hex());
    assert_eq!(value["sha256"], sha(1).hex());
    assert_eq!(serde_json::from_value::<FileDecl>(value).unwrap(), decl);
}

#[test]
fn file_declaration_refuses_a_prefixed_digest() {
    let prefixed =
        json!({"path": "a", "size": 1, "blake3": b3(1).to_string(), "sha256": sha(1).hex()});
    assert!(serde_json::from_value::<FileDecl>(prefixed).is_err());
}

#[test]
fn commit_body_uses_ref_as_the_key() {
    let body = CommitBody {
        ref_name: "refs/heads/main".to_owned(),
        expected_head: None,
        manifest: json!({"format": 1}),
        changes: Vec::new(),
        message: None,
        signatures: Vec::new(),
    };
    let value = serde_json::to_value(&body).unwrap();
    assert_eq!(value["ref"], "refs/heads/main");
    assert!(value["expected_head"].is_null());
    assert_eq!(serde_json::from_value::<CommitBody>(value).unwrap(), body);
}

#[test]
fn commit_body_defaults_signatures_to_empty() {
    let value = json!({"ref": "refs/heads/main", "expected_head": null, "manifest": {}});
    let body: CommitBody = serde_json::from_value(value).unwrap();
    assert_eq!(body.signatures, Vec::new());
}

#[test]
fn transfer_mode_is_lowercase() {
    assert_eq!(
        serde_json::to_string(&TransferMode::Single).unwrap(),
        "\"single\""
    );
    assert_eq!(
        serde_json::to_string(&TransferMode::Multipart).unwrap(),
        "\"multipart\""
    );
}

#[test]
fn missing_blob_round_trips() {
    let missing = MissingBlob {
        upload_id: "up_x".to_owned(),
        blake3: b3(2),
        size: 40,
        mode: TransferMode::Multipart,
        part_size: PART_SIZE,
        parts: 2,
        received: vec![1],
        part_url: "/api/v1/uploads/up_x/parts/{n}".to_owned(),
        complete_url: "/api/v1/uploads/up_x/complete".to_owned(),
        presigned: false,
    };
    let text = serde_json::to_string(&missing).unwrap();
    assert_eq!(serde_json::from_str::<MissingBlob>(&text).unwrap(), missing);
}

#[test]
fn tree_entry_round_trips_with_a_last_commit() {
    let entry = TreeEntry {
        path: "config.json".to_owned(),
        size: 612,
        mode: Mode::File,
        blake3: b3(3),
        state: "present".to_owned(),
        last_commit: Some(LastCommit {
            revision: b3(4),
            message: "Add config".to_owned(),
            at: "2026-12-15T10:11:00Z".to_owned(),
        }),
    };
    let text = serde_json::to_string(&entry).unwrap();
    assert_eq!(serde_json::from_str::<TreeEntry>(&text).unwrap(), entry);
}

#[test]
fn protocol_constants_match_the_spec() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(PART_SIZE, 33_554_432);
}

#[test]
fn a_changes_commit_has_no_manifest_and_round_trips() {
    let value = json!({
        "ref": "refs/heads/main",
        "expected_head": null,
        "message": "Add files via upload",
        "changes": [
            {"op": "put", "path": "a/b.bin", "blake3": b3(1).hex()},
            {"op": "delete", "path": "old.txt"}
        ]
    });
    let body: CommitBody = serde_json::from_value(value).unwrap();
    assert!(body.manifest.is_null());
    assert_eq!(body.changes.len(), 2);
    assert_eq!(body.changes[0].op, ChangeOp::Put);
    assert_eq!(body.changes[1].blake3, None);
    let again: CommitBody = serde_json::from_value(serde_json::to_value(&body).unwrap()).unwrap();
    assert_eq!(again, body);
}

#[test]
fn an_unknown_change_operation_is_refused() {
    let value = json!({"op": "rename", "path": "a"});
    assert!(serde_json::from_value::<Change>(value).is_err());
}

#[test]
fn a_purge_request_defaults_to_a_preview() {
    let body: PurgeRequest =
        serde_json::from_value(json!({"path": "w.bin", "reason": "licence"})).unwrap();
    assert!(!body.confirm);
    assert_eq!(body.path.as_deref(), Some("w.bin"));
    assert!(body.blake3.is_none());
    let text = serde_json::to_string(&body).unwrap();
    assert!(!text.contains("blake3"), "absent fields are not written");
}

#[test]
fn a_purge_request_needs_a_reason() {
    assert!(serde_json::from_value::<PurgeRequest>(json!({"path": "w.bin"})).is_err());
}

#[test]
fn a_purge_response_uses_bare_hex_for_the_digest() {
    let response = PurgeResponse {
        blake3: b3(7),
        size: 12,
        repositories: vec!["ada/model".to_owned()],
        hidden_repositories: 2,
        purged: true,
    };
    let value = serde_json::to_value(&response).unwrap();
    assert_eq!(value["blake3"], json!(b3(7).hex()));
    let back: PurgeResponse = serde_json::from_value(value).unwrap();
    assert_eq!(back, response);
}

#[test]
fn a_tag_request_carries_a_prefixed_revision() {
    let body = CreateRefRequest {
        name: "refs/tags/v1".to_owned(),
        revision: b3(2),
    };
    let value = serde_json::to_value(&body).unwrap();
    assert!(value["revision"].as_str().unwrap().starts_with("blake3:"));
    assert_eq!(
        serde_json::from_value::<CreateRefRequest>(value).unwrap(),
        body
    );
}

#[test]
fn an_update_with_no_fields_is_empty_json() {
    let text = serde_json::to_string(&UpdateModelRequest::default()).unwrap();
    assert_eq!(text, "{}");
}

#[test]
fn a_number_in_the_manifest_reads_the_same_after_printing() {
    // Without exact float parsing this value reads back one unit in the last place away.
    let text = r#"{"ref":"refs/heads/main","expected_head":null,"manifest":{"entries":[7777777777777777177777777777777777777777777777777777777777777777777777777777777777777777777777777777]},"signatures":[]}"#;
    let first: CommitBody = serde_json::from_str(text).unwrap();
    let printed = serde_json::to_string(&first).unwrap();
    let second: CommitBody = serde_json::from_str(&printed).unwrap();
    assert_eq!(first, second);
}
