// SPDX-License-Identifier: Apache-2.0
//! The conformance suite against a real S3-compatible server, run only when configured.
//!
//! Set `KIPU_TEST_S3_ENDPOINT`, `KIPU_TEST_S3_BUCKET`, `KIPU_TEST_S3_ACCESS_KEY` and
//! `KIPU_TEST_S3_SECRET_KEY`, then run `cargo test -p kipu-storage -- --ignored s3_live`.
//! Optional: `KIPU_TEST_S3_REGION` (default `us-east-1`) and `KIPU_TEST_S3_PATH_STYLE`
//! (default `true`). Every run writes under a fresh prefix. `scripts/s3-conformance.sh` starts a
//! throwaway server and sets these variables.

use std::sync::Arc;

use kipu_core::Digest;
use uuid::Uuid;

use crate::conformance::run_conformance;
use crate::s3::{S3Config, S3Store};
use crate::{bytes_stream, collect, BlobStore};

/// Smallest part size real S3 servers accept for every part but the last.
const MIN_PART: u64 = 5 * 1024 * 1024;

/// Read the `KIPU_TEST_S3_*` variables; `None` when a required one is unset or empty.
fn live_config() -> Option<S3Config> {
    let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    Some(S3Config {
        endpoint: var("KIPU_TEST_S3_ENDPOINT")?,
        region: var("KIPU_TEST_S3_REGION").unwrap_or_else(|| "us-east-1".to_owned()),
        bucket: var("KIPU_TEST_S3_BUCKET")?,
        prefix: format!("conformance-{}/", Uuid::now_v7()),
        path_style: var("KIPU_TEST_S3_PATH_STYLE").is_none_or(|value| value != "false"),
        part_size: MIN_PART,
        access_key: var("KIPU_TEST_S3_ACCESS_KEY")?,
        secret_key: var("KIPU_TEST_S3_SECRET_KEY")?,
    })
}

fn live_store() -> S3Store {
    let config = live_config().unwrap_or_else(|| {
        panic!(
            "set KIPU_TEST_S3_ENDPOINT, KIPU_TEST_S3_BUCKET, KIPU_TEST_S3_ACCESS_KEY and KIPU_TEST_S3_SECRET_KEY"
        )
    });
    S3Store::new(config).unwrap_or_else(|err| panic!("S3 store rejected the configuration: {err}"))
}

#[tokio::test]
#[ignore = "needs the KIPU_TEST_S3_* variables; scripts/s3-conformance.sh sets them"]
async fn live_server_passes_conformance() {
    run_conformance(Arc::new(live_store())).await.unwrap();
}

#[tokio::test]
#[ignore = "needs the KIPU_TEST_S3_* variables; scripts/s3-conformance.sh sets them"]
async fn live_server_round_trips_a_multipart_blob() {
    let store = live_store();
    // Three parts at the 5 MiB minimum: 5 MiB, 5 MiB and 2 MiB.
    let len: usize = 12 * 1024 * 1024;
    let data: Vec<u8> = (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let digest = Digest::blake3_of(&data);
    let size = store
        .put(&digest, bytes_stream(data.clone()))
        .await
        .unwrap();
    assert_eq!(size, u64::try_from(len).unwrap_or(u64::MAX));
    let whole = collect(store.get(&digest, None).await.unwrap())
        .await
        .unwrap();
    assert_eq!(whole, data, "whole multipart blob differs on read back");
    let window = collect(
        store
            .get(&digest, Some(5 * 1024 * 1024 - 7..5 * 1024 * 1024 + 9))
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        window,
        data[5 * 1024 * 1024 - 7..5 * 1024 * 1024 + 9].to_vec()
    );
    store.delete(&digest).await.unwrap();
}
