// SPDX-License-Identifier: Apache-2.0
//! Tests for the part plan: how a blob is cut, and which server declarations are refused.

use kipu_core::wire::{MissingBlob, TransferMode};
use kipu_core::Digest;

use crate::upload::PartPlan;
use crate::ClientError;

fn blob(size: u64, part_size: u64, parts: u32) -> MissingBlob {
    MissingBlob {
        upload_id: "up_test".to_owned(),
        blake3: Digest::blake3_of(b"blob"),
        size,
        mode: TransferMode::Multipart,
        part_size,
        parts,
        received: Vec::new(),
        part_url: "/api/v1/uploads/up_test/parts/{n}".to_owned(),
        complete_url: "/api/v1/uploads/up_test/complete".to_owned(),
        presigned: false,
    }
}

#[test]
fn every_part_but_the_last_is_full_and_the_last_takes_the_rest() {
    let plan = PartPlan::new(&blob(10, 4, 3)).expect("a valid plan");
    assert_eq!(plan.range(1), (0, 4));
    assert_eq!(plan.range(2), (4, 4));
    assert_eq!(plan.range(3), (8, 2));
}

#[test]
fn an_empty_blob_is_one_empty_part() {
    let plan = PartPlan::new(&blob(0, 4, 1)).expect("a valid plan");
    assert_eq!(plan.range(1), (0, 0));
}

#[test]
fn a_part_count_that_does_not_match_the_size_is_refused() {
    let err = PartPlan::new(&blob(10, 4, 2)).expect_err("10 bytes in 4-byte parts is 3 parts");
    assert!(matches!(err, ClientError::Protocol(text) if text.contains("3 expected")));
}

#[test]
fn a_zero_part_size_is_refused() {
    let err = PartPlan::new(&blob(10, 0, 1)).expect_err("a zero part size cannot divide the blob");
    assert!(matches!(err, ClientError::Protocol(_)));
}
