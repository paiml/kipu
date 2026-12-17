// SPDX-License-Identifier: Apache-2.0
//! Request and response bodies of the v1 API: arbitrary bytes never panic any reader, and a body
//! that parses prints back to something that parses to the same value. A commit body's manifest
//! never panics the manifest reader either.

#![no_main]

use kipu_core::manifest::Manifest;
use kipu_core::wire::{
    Change, CommitBody, CommitsResponse, CompleteRequest, CreateModelRequest, FileDecl, ModelList,
    PreuploadRequest, PreuploadResponse, TreeResponse,
};
use libfuzzer_sys::fuzz_target;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Whatever parses as `T` must serialize and parse again to an equal value.
fn round_trips<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(data: &[u8]) {
    let Ok(first) = serde_json::from_slice::<T>(data) else {
        return;
    };
    let text = serde_json::to_vec(&first).expect("a parsed body serializes");
    let second: T = serde_json::from_slice(&text).expect("a printed body parses");
    assert_eq!(first, second);
}

fuzz_target!(|data: &[u8]| {
    round_trips::<CreateModelRequest>(data);
    round_trips::<FileDecl>(data);
    round_trips::<PreuploadRequest>(data);
    round_trips::<PreuploadResponse>(data);
    round_trips::<CompleteRequest>(data);
    round_trips::<Change>(data);
    round_trips::<ModelList>(data);
    round_trips::<TreeResponse>(data);
    round_trips::<CommitsResponse>(data);
    if let Ok(body) = serde_json::from_slice::<CommitBody>(data) {
        round_trips::<CommitBody>(data);
        let _ = Manifest::from_value(body.manifest);
    }
});
