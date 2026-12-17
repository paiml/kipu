// SPDX-License-Identifier: Apache-2.0
//! Backend-independent conformance checks that any `BlobStore` must pass.

use std::fmt::{Debug, Display};
use std::ops::Range;
use std::sync::Arc;

use kipu_core::Digest;

use crate::{bytes_stream, collect, BlobStore, StorageError};

/// Number of concurrent writers used by the same-digest race check.
const WRITERS: usize = 8;

/// Outcome of one check: `Ok` when the store behaves, otherwise a description of the failure.
type Check = Result<(), String>;

/// Run every backend-independent check against `store`, returning the first failure.
pub async fn run_conformance<S: BlobStore + 'static>(store: Arc<S>) -> Result<(), String> {
    check_round_trip(&*store).await?;
    check_ranged_get(&*store).await?;
    check_head_and_delete(&*store).await?;
    check_list(&*store).await?;
    check_overwrite(&*store).await?;
    check_mismatch(&*store).await?;
    check_unsupported(&*store).await?;
    check_concurrent_writers(store).await
}

fn ensure(condition: bool, message: &str) -> Check {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

fn ensure_eq<T: PartialEq + Debug>(got: &T, want: &T, what: &str) -> Check {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, want {want:?}"))
    }
}

fn step<E: Display>(what: &'static str) -> impl Fn(E) -> String {
    move |err| format!("{what}: {err}")
}

fn payload(seed: u8, len: usize) -> Vec<u8> {
    (0u8..=255)
        .cycle()
        .take(len)
        .map(|b| b.wrapping_add(seed))
        .collect()
}

fn len_u64(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

async fn put_blob<S: BlobStore>(store: &S, data: Vec<u8>) -> Result<Digest, String> {
    let digest = Digest::blake3_of(&data);
    let want = len_u64(&data);
    let size = store
        .put(&digest, bytes_stream(data))
        .await
        .map_err(step("put"))?;
    ensure_eq(&size, &want, "put returned wrong size")?;
    Ok(digest)
}

async fn read_range<S: BlobStore>(
    store: &S,
    digest: &Digest,
    range: Option<Range<u64>>,
) -> Result<Vec<u8>, String> {
    let body = store.get(digest, range).await.map_err(step("get"))?;
    collect(body).await.map_err(step("read body"))
}

async fn head<S: BlobStore>(store: &S, digest: &Digest) -> Result<Option<u64>, String> {
    store.head(digest).await.map_err(step("head"))
}

async fn list<S: BlobStore>(store: &S, prefix: &str) -> Result<Vec<Digest>, String> {
    store.list(prefix).await.map_err(step("list"))
}

async fn check_round_trip<S: BlobStore>(store: &S) -> Check {
    let data = payload(1, 1000);
    let digest = put_blob(store, data.clone()).await?;
    ensure_eq(
        &read_range(store, &digest, None).await?,
        &data,
        "round trip bytes",
    )
}

async fn expect_unsatisfiable<S: BlobStore>(
    store: &S,
    digest: &Digest,
    range: Range<u64>,
) -> Check {
    match store.get(digest, Some(range.clone())).await {
        Err(StorageError::RangeNotSatisfiable) => Ok(()),
        Err(other) => Err(format!(
            "range {range:?}: expected RangeNotSatisfiable, got {other}"
        )),
        Ok(_) => Err(format!(
            "range {range:?}: expected RangeNotSatisfiable, got a stream"
        )),
    }
}

async fn check_ranged_get<S: BlobStore>(store: &S) -> Check {
    let data = payload(2, 1000);
    let digest = put_blob(store, data.clone()).await?;
    ensure_eq(
        &read_range(store, &digest, Some(0..10)).await?,
        &data[0..10].to_vec(),
        "start range",
    )?;
    ensure_eq(
        &read_range(store, &digest, Some(400..500)).await?,
        &data[400..500].to_vec(),
        "middle range",
    )?;
    ensure_eq(
        &read_range(store, &digest, Some(990..1000)).await?,
        &data[990..].to_vec(),
        "end range",
    )?;
    expect_unsatisfiable(store, &digest, 995..1001).await?;
    let (reversed_lo, reversed_hi) = (5u64, 3u64);
    expect_unsatisfiable(store, &digest, reversed_lo..reversed_hi).await
}

async fn check_head_and_delete<S: BlobStore>(store: &S) -> Check {
    let data = payload(3, 77);
    let digest = Digest::blake3_of(&data);
    store
        .delete(&digest)
        .await
        .map_err(step("delete before put"))?;
    ensure_eq(&head(store, &digest).await?, &None, "head before put")?;
    put_blob(store, data).await?;
    ensure_eq(&head(store, &digest).await?, &Some(77), "head after put")?;
    store.delete(&digest).await.map_err(step("delete"))?;
    ensure_eq(&head(store, &digest).await?, &None, "head after delete")?;
    store.delete(&digest).await.map_err(step("second delete"))
}

async fn check_list<S: BlobStore>(store: &S) -> Check {
    let a = put_blob(store, payload(4, 40)).await?;
    let b = put_blob(store, payload(5, 40)).await?;
    let everything = list(store, "").await?;
    ensure(
        everything.contains(&a) && everything.contains(&b),
        "list without prefix misses a stored digest",
    )?;
    let a_hex = a.hex();
    let prefix = &a_hex[..8];
    let narrowed = list(store, prefix).await?;
    ensure(narrowed.contains(&a), "prefix list misses its own digest")?;
    ensure(
        narrowed.iter().all(|d| d.hex().starts_with(prefix)),
        "prefix list returned a non-matching digest",
    )?;
    ensure(
        list(store, &b.hex()).await?.contains(&b),
        "full-hex prefix misses its digest",
    )
}

async fn check_overwrite<S: BlobStore>(store: &S) -> Check {
    let data = payload(6, 300);
    let digest = put_blob(store, data.clone()).await?;
    let size = store
        .put(&digest, bytes_stream(data))
        .await
        .map_err(step("second put"))?;
    ensure_eq(&size, &300, "second put size")?;
    let copies = list(store, "")
        .await?
        .iter()
        .filter(|d| **d == digest)
        .count();
    ensure_eq(&copies, &1, "digest listed once after double put")
}

fn expect_mismatch(result: Result<u64, StorageError>, claimed: &Digest, actual: &Digest) -> Check {
    match result {
        Err(StorageError::DigestMismatch {
            expected,
            actual: got,
        }) => ensure(
            expected == *claimed && got == *actual,
            "mismatch error names the wrong digests",
        ),
        Err(other) => Err(format!("expected DigestMismatch, got {other}")),
        Ok(size) => Err(format!("mismatched put was accepted with size {size}")),
    }
}

async fn check_mismatch<S: BlobStore>(store: &S) -> Check {
    let data = payload(7, 500);
    let claimed = Digest::blake3_of(&payload(8, 500));
    let actual = Digest::blake3_of(&data);
    store.delete(&claimed).await.map_err(step("delete"))?;
    store.delete(&actual).await.map_err(step("delete"))?;
    let result = store.put(&claimed, bytes_stream(data)).await;
    expect_mismatch(result, &claimed, &actual)?;
    ensure_eq(
        &head(store, &claimed).await?,
        &None,
        "rejected blob is visible",
    )?;
    ensure_eq(
        &head(store, &actual).await?,
        &None,
        "bytes stored under their real hash after rejection",
    )?;
    let listed = list(store, "").await?;
    ensure(
        !listed.contains(&claimed) && !listed.contains(&actual),
        "rejected blob is listed",
    )
}

async fn check_unsupported<S: BlobStore>(store: &S) -> Check {
    let digest = Digest::sha256_of(b"sha256 blob");
    let put = store
        .put(&digest, bytes_stream(b"sha256 blob".to_vec()))
        .await;
    ensure(
        matches!(put, Err(StorageError::Unsupported)),
        "sha256 put must be Unsupported",
    )?;
    ensure(
        matches!(store.head(&digest).await, Err(StorageError::Unsupported)),
        "sha256 head must be Unsupported",
    )
}

async fn check_concurrent_writers<S: BlobStore + 'static>(store: Arc<S>) -> Check {
    let data = payload(20, 3 * 64 * 1024 + 17);
    let want = len_u64(&data);
    let digest = Digest::blake3_of(&data);
    let writers: Vec<_> = (0..WRITERS)
        .map(|_| {
            let store = Arc::clone(&store);
            let data = data.clone();
            tokio::spawn(async move { store.put(&digest, bytes_stream(data)).await })
        })
        .collect();
    for writer in writers {
        let size = writer
            .await
            .map_err(step("writer task"))?
            .map_err(step("concurrent put"))?;
        ensure_eq(&size, &want, "concurrent put size")?;
    }
    ensure_eq(
        &head(&*store, &digest).await?,
        &Some(want),
        "head after concurrent puts",
    )?;
    ensure_eq(
        &read_range(&*store, &digest, None).await?,
        &data,
        "bytes after concurrent puts",
    )?;
    let copies = list(&*store, "")
        .await?
        .iter()
        .filter(|d| **d == digest)
        .count();
    ensure_eq(&copies, &1, "digest listed once after concurrent puts")
}
