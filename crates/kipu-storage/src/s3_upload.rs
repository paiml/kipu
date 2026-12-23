// SPDX-License-Identifier: Apache-2.0
//! Uploads for the S3 backend: one `PutObject` for small blobs, otherwise a multipart upload.
//!
//! The digest is checked over the whole stream before the object becomes visible: a single
//! `PutObject` follows the check, and `CompleteMultipartUpload` is only sent after the check.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use kipu_core::{Algorithm, Digest};
use reqwest::header::ETAG;
use rusty_s3::actions::{CompleteMultipartUploadResponse, CreateMultipartUpload, S3Action as _};

use crate::s3::{blob_key, S3Store};
use crate::s3_http::{backend_error, error_code, send, transport};
use crate::{ensure_blake3, ByteStream, Result, StorageError};

/// Most parts one multipart upload may have.
const MAX_PARTS: u64 = 10_000;

/// Parts that use one size before the size doubles.
const PARTS_PER_TIER: u64 = 1_000;

/// Largest part S3 accepts, 5 GiB.
const MAX_PART_SIZE: u64 = 5 * 1024 * 1024 * 1024;

/// How long a presigned upload request stays valid.
const PRESIGN_FOR: Duration = Duration::from_secs(3600);

/// Upload `data` as the blob named `expected`, checking the digest before it is visible.
pub(crate) async fn put(store: &S3Store, expected: &Digest, data: ByteStream) -> Result<u64> {
    ensure_blake3(expected)?;
    let key = blob_key(&store.prefix, expected);
    let mut source = PartSource::new(data);
    source.fill_past(store.part_size).await?;
    if source.eof && (source.buf.len() as u64) <= store.part_size {
        return put_single(store, expected, &key, source).await;
    }
    let upload_id = create_upload(store, &key).await?;
    let result = upload_all(store, expected, &key, &upload_id, source).await;
    if result.is_err() {
        abort_upload(store, &key, &upload_id).await;
    }
    result
}

/// Size of part `part_number` (counted from one) when parts start at `base` bytes.
pub(crate) fn part_size_for(base: u64, part_number: u64) -> u64 {
    let tier = (part_number.saturating_sub(1) / PARTS_PER_TIER).min(20);
    base.saturating_mul(1u64 << tier).min(MAX_PART_SIZE)
}

/// Bytes read from a stream, hashed as they arrive, with a buffer of the part in progress.
struct PartSource {
    data: ByteStream,
    buf: BytesMut,
    eof: bool,
    hasher: blake3::Hasher,
}

impl PartSource {
    fn new(data: ByteStream) -> Self {
        Self {
            data,
            buf: BytesMut::new(),
            eof: false,
            hasher: blake3::Hasher::new(),
        }
    }

    /// Read chunks until the buffer holds more than `limit` bytes or the stream ends.
    async fn fill_past(&mut self, limit: u64) -> Result<()> {
        while (self.buf.len() as u64) <= limit && !self.eof {
            match self.data.next().await {
                Some(Ok(chunk)) => {
                    self.hasher.update(&chunk);
                    self.buf.extend_from_slice(&chunk);
                }
                Some(Err(err)) => return Err(StorageError::Io(err)),
                None => self.eof = true,
            }
        }
        Ok(())
    }

    /// Digest of every byte read so far.
    fn digest(&self) -> Digest {
        Digest::new(Algorithm::Blake3, *self.hasher.finalize().as_bytes())
    }

    /// The next part of at most `size` bytes, or `None` once the stream is exhausted.
    async fn next_part(&mut self, size: u64) -> Result<Option<Bytes>> {
        self.fill_past(size).await?;
        if self.buf.is_empty() {
            return Ok(None);
        }
        let take = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .min(self.buf.len());
        Ok(Some(self.buf.split_to(take).freeze()))
    }
}

/// Check the digest of a small stream and send it with one `PutObject`.
async fn put_single(
    store: &S3Store,
    expected: &Digest,
    key: &str,
    source: PartSource,
) -> Result<u64> {
    let actual = source.digest();
    if actual != *expected {
        return Err(StorageError::DigestMismatch {
            expected: *expected,
            actual,
        });
    }
    let body = source.buf.freeze();
    let size = body.len() as u64;
    let url = store
        .bucket
        .put_object(Some(&store.credentials), key)
        .sign(PRESIGN_FOR);
    let resp = send(|| store.client.put(url.clone()).body(body.clone())).await?;
    if resp.status().is_success() {
        Ok(size)
    } else {
        Err(backend_error("put", resp).await)
    }
}

/// Upload every part, check the digest, then complete the multipart upload.
async fn upload_all(
    store: &S3Store,
    expected: &Digest,
    key: &str,
    upload_id: &str,
    mut source: PartSource,
) -> Result<u64> {
    let mut etags = Vec::new();
    let mut size = 0u64;
    loop {
        let number = etags.len() as u64 + 1;
        if number > MAX_PARTS {
            return Err(StorageError::Backend(
                "object needs more parts than multipart allows".into(),
            ));
        }
        let Some(part) = source
            .next_part(part_size_for(store.part_size, number))
            .await?
        else {
            break;
        };
        size += part.len() as u64;
        etags.push(upload_part(store, key, upload_id, number, part).await?);
    }
    let actual = source.digest();
    if actual != *expected {
        return Err(StorageError::DigestMismatch {
            expected: *expected,
            actual,
        });
    }
    complete_upload(store, key, upload_id, &etags).await?;
    Ok(size)
}

/// Start a multipart upload and return its upload ID.
async fn create_upload(store: &S3Store, key: &str) -> Result<String> {
    let url = store
        .bucket
        .create_multipart_upload(Some(&store.credentials), key)
        .sign(PRESIGN_FOR);
    let resp = send(|| store.client.post(url.clone())).await?;
    if !resp.status().is_success() {
        return Err(backend_error("create multipart upload", resp).await);
    }
    let body = resp.text().await.map_err(transport)?;
    let created = CreateMultipartUpload::parse_response(&body).map_err(|_| {
        StorageError::Backend("create multipart upload: unreadable response".into())
    })?;
    Ok(created.upload_id().to_owned())
}

/// Send one part and return its `ETag`.
async fn upload_part(
    store: &S3Store,
    key: &str,
    upload_id: &str,
    number: u64,
    body: Bytes,
) -> Result<String> {
    let part_number = u16::try_from(number)
        .map_err(|_| StorageError::Backend("part number out of range".into()))?;
    let url = store
        .bucket
        .upload_part(Some(&store.credentials), key, part_number, upload_id)
        .sign(PRESIGN_FOR);
    let resp = send(|| store.client.put(url.clone()).body(body.clone())).await?;
    if !resp.status().is_success() {
        return Err(backend_error("upload part", resp).await);
    }
    resp.headers()
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| StorageError::Backend("upload part: missing ETag".into()))
}

/// Complete the upload. S3 can answer 200 with an `Error` body, which counts as a failure.
async fn complete_upload(
    store: &S3Store,
    key: &str,
    upload_id: &str,
    etags: &[String],
) -> Result<()> {
    let action = store.bucket.complete_multipart_upload(
        Some(&store.credentials),
        key,
        upload_id,
        etags.iter().map(String::as_str),
    );
    let url = action.sign(PRESIGN_FOR);
    let body = Bytes::from(action.body());
    let resp = send(|| store.client.post(url.clone()).body(body.clone())).await?;
    if !resp.status().is_success() {
        return Err(backend_error("complete multipart upload", resp).await);
    }
    let text = resp.text().await.map_err(transport)?;
    match CompleteMultipartUploadResponse::parse(&text) {
        Ok(_) if !text.contains("<Error") => Ok(()),
        _ => Err(complete_error(&text)),
    }
}

/// Error for a completion answer that is not a success, with the S3 error code when it has one.
fn complete_error(text: &str) -> StorageError {
    match error_code(text) {
        Some(code) => StorageError::Backend(format!("complete multipart upload failed: {code}")),
        None => StorageError::Backend("complete multipart upload failed".into()),
    }
}

/// Abort an unfinished upload so its parts stop taking space; a failure here is only logged.
async fn abort_upload(store: &S3Store, key: &str, upload_id: &str) {
    let url = store
        .bucket
        .abort_multipart_upload(Some(&store.credentials), key, upload_id)
        .sign(PRESIGN_FOR);
    match send(|| store.client.delete(url.clone())).await {
        Ok(resp) if resp.status().is_success() || resp.status().as_u16() == 404 => {}
        _ => tracing::warn!("could not abort an unfinished S3 multipart upload"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 32 * 1024 * 1024;

    #[test]
    fn first_thousand_parts_keep_the_base_size() {
        assert_eq!(part_size_for(BASE, 1), BASE);
        assert_eq!(part_size_for(BASE, 1_000), BASE);
    }

    #[test]
    fn later_parts_double_every_thousand() {
        assert_eq!(part_size_for(BASE, 1_001), 2 * BASE);
        assert_eq!(part_size_for(BASE, 2_001), 4 * BASE);
        assert_eq!(part_size_for(BASE, 4_001), 16 * BASE);
    }

    #[test]
    fn part_size_never_exceeds_the_s3_limit() {
        assert_eq!(part_size_for(1024 * 1024 * 1024, 15_000), MAX_PART_SIZE);
        assert_eq!(part_size_for(u64::MAX, 1), MAX_PART_SIZE);
        assert_eq!(part_size_for(BASE, u64::MAX), MAX_PART_SIZE);
    }

    #[test]
    fn complete_error_names_only_the_code() {
        let err = complete_error("<Error><Code>InternalError</Code><Key>secret/key</Key></Error>");
        assert_eq!(
            err.to_string(),
            "storage backend: complete multipart upload failed: InternalError"
        );
        let bare = complete_error("<html>bad gateway</html>");
        assert!(!bare.to_string().contains("html"));
    }
}
