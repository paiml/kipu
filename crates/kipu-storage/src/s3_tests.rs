// SPDX-License-Identifier: Apache-2.0
//! Tests of the S3 backend against the in-process fake server.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use kipu_core::Digest;

use crate::conformance::run_conformance;
use crate::fake_s3::{FakeS3, Recorded};
use crate::s3::{S3Config, S3Store};
use crate::{bytes_stream, collect, BlobStore, ByteStream, StorageError};

const ACCESS_KEY: &str = "KIPUTESTACCESS";
const SECRET_KEY: &str = "kipu-test-secret-7731";
const BUCKET: &str = "models";
/// Part size for the multipart tests: a 300 KiB blob becomes five parts.
const PART: u64 = 64 * 1024;
const LARGE: usize = 300 * 1024;

fn config(endpoint: &str, bucket: &str, part_size: u64) -> S3Config {
    S3Config {
        endpoint: endpoint.to_owned(),
        region: "us-east-1".to_owned(),
        bucket: bucket.to_owned(),
        prefix: String::new(),
        path_style: true,
        part_size,
        access_key: ACCESS_KEY.to_owned(),
        secret_key: SECRET_KEY.to_owned(),
    }
}

async fn setup(part_size: u64) -> (FakeS3, S3Store) {
    let fake = FakeS3::start(BUCKET).await;
    let store = S3Store::new(config(fake.endpoint(), BUCKET, part_size)).unwrap();
    (fake, store)
}

fn payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0).wrapping_add(seed))
        .collect()
}

fn object_key(digest: &Digest) -> String {
    let hex = digest.hex();
    format!("blobs/blake3/{}/{hex}", &hex[..2])
}

fn stream_of(data: Vec<u8>) -> ByteStream {
    bytes_stream(data)
}

/// A source that yields `head`, then fails the way a dropped connection does.
fn failing_stream(head: Vec<u8>) -> ByteStream {
    let items: Vec<io::Result<Bytes>> = vec![
        Ok(Bytes::from(head)),
        Err(io::Error::other("source went away")),
    ];
    Box::pin(futures::stream::iter(items))
}

/// Requests whose method and path match, in arrival order.
fn requests_to(fake: &FakeS3, method: &str, key: &str) -> Vec<Recorded> {
    let path = format!("/{BUCKET}/{key}");
    fake.requests()
        .into_iter()
        .filter(|r| r.method == method && r.path == path)
        .collect()
}

/// Requests that are part uploads of the object at `key`.
fn part_uploads(fake: &FakeS3, key: &str) -> Vec<Recorded> {
    requests_to(fake, "PUT", key)
        .into_iter()
        .filter(|r| r.param("partNumber").is_some())
        .collect()
}

fn assert_nothing_visible(fake: &FakeS3) {
    assert!(
        fake.keys().is_empty(),
        "objects left behind: {:?}",
        fake.keys()
    );
    assert_eq!(fake.open_uploads(), 0, "multipart upload left open");
}

#[tokio::test]
async fn conformance_passes_with_multipart_blobs() {
    let (_fake, store) = setup(PART).await;
    run_conformance(Arc::new(store)).await.unwrap();
}

#[tokio::test]
async fn blob_larger_than_one_part_goes_multipart_and_reads_back() {
    let (fake, store) = setup(PART).await;
    let data = payload(9, LARGE);
    let digest = Digest::blake3_of(&data);
    let key = object_key(&digest);

    let size = store.put(&digest, stream_of(data.clone())).await.unwrap();
    assert_eq!(size, LARGE as u64);
    assert_eq!(fake.object(&key).unwrap(), data);
    assert_eq!(part_uploads(&fake, &key).len(), 5);
    assert_eq!(
        requests_to(&fake, "POST", &key).len(),
        2,
        "create and complete"
    );
    assert_eq!(fake.open_uploads(), 0);

    let whole = collect(store.get(&digest, None).await.unwrap())
        .await
        .unwrap();
    assert_eq!(whole, data);
    let across = collect(store.get(&digest, Some(65530..70000)).await.unwrap())
        .await
        .unwrap();
    assert_eq!(across, data[65530..70000].to_vec());
    let tail = collect(
        store
            .get(&digest, Some(LARGE as u64 - 3..LARGE as u64))
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(tail, data[LARGE - 3..].to_vec());
}

#[tokio::test]
async fn empty_range_is_empty_without_a_request() {
    let (fake, store) = setup(PART).await;
    let data = payload(10, 100);
    let digest = Digest::blake3_of(&data);
    store.put(&digest, stream_of(data)).await.unwrap();
    let before = requests_to(&fake, "GET", &object_key(&digest)).len();
    let empty = collect(store.get(&digest, Some(40..40)).await.unwrap())
        .await
        .unwrap();
    assert_eq!(empty, Vec::<u8>::new());
    assert_eq!(
        requests_to(&fake, "GET", &object_key(&digest)).len(),
        before
    );
}

#[tokio::test]
async fn head_and_delete_follow_the_status_rules() {
    let (fake, store) = setup(PART).await;
    let data = payload(11, 77);
    let digest = Digest::blake3_of(&data);
    assert_eq!(store.head(&digest).await.unwrap(), None);
    store.put(&digest, stream_of(data)).await.unwrap();
    assert_eq!(store.head(&digest).await.unwrap(), Some(77));
    store.delete(&digest).await.unwrap();
    assert_eq!(store.head(&digest).await.unwrap(), None);
    store.delete(&digest).await.unwrap();
    assert!(
        fake.requests().iter().all(|r| r.signed),
        "a request reached the server without a signature"
    );
}

#[tokio::test]
async fn wrong_digest_on_a_small_upload_leaves_nothing() {
    let (fake, store) = setup(PART).await;
    let data = payload(12, 500);
    let claimed = Digest::blake3_of(&payload(13, 500));
    let result = store.put(&claimed, stream_of(data)).await;
    assert!(matches!(result, Err(StorageError::DigestMismatch { .. })));
    assert_nothing_visible(&fake);
}

#[tokio::test]
async fn wrong_digest_on_a_multipart_upload_aborts() {
    let (fake, store) = setup(PART).await;
    let data = payload(14, LARGE);
    let claimed = Digest::blake3_of(&payload(15, LARGE));
    let key = object_key(&claimed);
    let result = store.put(&claimed, stream_of(data)).await;
    assert!(matches!(result, Err(StorageError::DigestMismatch { .. })));
    assert_nothing_visible(&fake);
    let aborts = fake
        .requests()
        .into_iter()
        .filter(|r| r.method == "DELETE" && r.param("uploadId").is_some())
        .count();
    assert_eq!(aborts, 1, "the upload must be aborted once");
    assert!(requests_to(&fake, "PUT", &key).len() >= 5);
}

#[tokio::test]
async fn failing_source_on_a_small_upload_stores_nothing() {
    let (fake, store) = setup(PART).await;
    let digest = Digest::blake3_of(&payload(16, 100));
    let result = store.put(&digest, failing_stream(payload(16, 100))).await;
    assert!(result.is_err());
    assert_nothing_visible(&fake);
}

#[tokio::test]
async fn failing_source_on_a_multipart_upload_aborts() {
    let (fake, store) = setup(PART).await;
    let data = payload(17, LARGE);
    let digest = Digest::blake3_of(&data);
    let result = store.put(&digest, failing_stream(data)).await;
    assert!(result.is_err());
    assert_nothing_visible(&fake);
    assert!(fake
        .requests()
        .iter()
        .any(|r| r.method == "DELETE" && r.param("uploadId").is_some()));
}

#[tokio::test]
async fn transient_503_is_retried_until_success() {
    let (fake, store) = setup(PART).await;
    let data = payload(18, 900);
    let digest = Digest::blake3_of(&data);
    let key = object_key(&digest);
    fake.fail_next(503, 2);
    store.put(&digest, stream_of(data.clone())).await.unwrap();
    assert_eq!(fake.object(&key).unwrap(), data);
    assert_eq!(requests_to(&fake, "PUT", &key).len(), 3);
}

#[tokio::test]
async fn permanent_403_is_an_error_without_secrets() {
    let (fake, store) = setup(PART).await;
    let data = payload(19, 900);
    let digest = Digest::blake3_of(&data);
    let key = object_key(&digest);
    fake.fail_next(403, 10);
    let err = store.put(&digest, stream_of(data)).await.unwrap_err();
    assert!(matches!(err, StorageError::Backend(_)), "got {err:?}");
    let text = err.to_string();
    assert!(!text.contains(SECRET_KEY), "secret in error: {text}");
    assert!(!text.contains("Signature"), "signature in error: {text}");
    assert_eq!(
        requests_to(&fake, "PUT", &key).len(),
        1,
        "403 must not be retried"
    );
}

#[tokio::test]
async fn error_body_on_complete_is_a_failure() {
    let (fake, store) = setup(PART).await;
    let data = payload(20, LARGE);
    let digest = Digest::blake3_of(&data);
    fake.complete_error_next(1);
    let result = store.put(&digest, stream_of(data)).await;
    assert!(result.is_err(), "an <Error> body on complete was accepted");
    assert_nothing_visible(&fake);
}

#[tokio::test]
async fn listing_follows_pages_and_ignores_foreign_keys() {
    let fake = FakeS3::start(BUCKET).await;
    let mut cfg = config(fake.endpoint(), BUCKET, PART);
    cfg.prefix = "archive".to_owned();
    let store = S3Store::new(cfg).unwrap();
    let mut digests = Vec::new();
    for seed in 30..35u8 {
        let data = payload(seed, 50);
        let digest = Digest::blake3_of(&data);
        store.put(&digest, stream_of(data)).await.unwrap();
        digests.push(digest);
    }
    fake.seed("archive/blobs/blake3/ab/not-a-digest", vec![1]);
    fake.seed("elsewhere/blobs/blake3/ab/cd", vec![2]);

    let mut listed = store.list("").await.unwrap();
    assert_eq!(listed.len(), 5);
    let mut sorted = digests.clone();
    sorted.sort_by_key(Digest::hex);
    listed.sort_by_key(Digest::hex);
    assert_eq!(listed, sorted);
    let page_requests = fake
        .requests()
        .iter()
        .filter(|r| r.method == "GET" && r.path.trim_end_matches('/') == format!("/{BUCKET}"))
        .count();
    assert!(
        page_requests >= 3,
        "pages of two need three requests, got {page_requests}: {:?}",
        fake.requests()
    );
    assert!(fake
        .keys()
        .iter()
        .all(|k| k.starts_with("archive/blobs/blake3/") || k.starts_with("elsewhere/")));
    assert_eq!(store.list("ZZ").await.unwrap(), Vec::<Digest>::new());
    let one = digests[0].hex();
    assert_eq!(store.list(&one[..12]).await.unwrap(), vec![digests[0]]);
}

#[tokio::test]
async fn probe_succeeds_on_the_bucket_and_fails_on_a_missing_one() {
    let fake = FakeS3::start(BUCKET).await;
    let good = S3Store::new(config(fake.endpoint(), BUCKET, PART)).unwrap();
    good.probe().await.unwrap();

    let missing = S3Store::new(config(fake.endpoint(), "absent", PART)).unwrap();
    let err = missing.probe().await.unwrap_err();
    let text = err.to_string();
    assert!(matches!(err, StorageError::Backend(_)), "got {err:?}");
    assert!(text.contains("404"), "status missing: {text}");
    assert!(text.contains("NoSuchBucket"), "error code missing: {text}");
    assert!(!text.contains(SECRET_KEY));
}

#[tokio::test]
async fn debug_output_never_shows_the_key() {
    let fake = FakeS3::start(BUCKET).await;
    let cfg = config(fake.endpoint(), BUCKET, PART);
    assert!(!format!("{cfg:?}").contains(SECRET_KEY));
    assert!(!format!("{cfg:?}").contains(ACCESS_KEY));
    let store = S3Store::new(cfg).unwrap();
    assert!(!format!("{store:?}").contains(SECRET_KEY));
    assert!(!format!("{store:?}").contains(ACCESS_KEY));
}
