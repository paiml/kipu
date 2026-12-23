// SPDX-License-Identifier: Apache-2.0
//! S3-compatible backend: blobs at `{prefix}blobs/blake3/{aa}/{hex}` in one bucket.
//!
//! Requests are signed with `rusty-s3`, which does no I/O; this module sends them with
//! `reqwest`. Uploads live in [`crate::s3_upload`] and shared HTTP handling in [`crate::s3_http`].

use std::fmt;
use std::ops::Range;
use std::time::Duration;

use async_trait::async_trait;
use kipu_core::{Algorithm, Digest};
use reqwest::header::{CONTENT_LENGTH, RANGE};
use reqwest::StatusCode;
use reqwest::Url;
use rusty_s3::actions::{ListObjectsV2, ListObjectsV2Response, S3Action as _};
use rusty_s3::{Bucket, Credentials, UrlStyle};

use crate::s3_http::{backend_error, body_stream, send, transport};
use crate::{
    bytes_stream, ensure_blake3, resolve_range, s3_upload, BlobStore, ByteStream, Capabilities,
    Result, StorageError,
};

/// How long a presigned request stays valid after it is signed.
const PRESIGN_FOR: Duration = Duration::from_secs(3600);

/// Largest object size S3 accepts, 5 TiB.
const MAX_OBJECT_SIZE: u64 = 5 * 1024 * 1024 * 1024 * 1024;

/// Connection settings and credentials for one S3-compatible bucket.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Config {
    /// Base URL of the server, `http` or `https`, without a path, query or credentials.
    pub endpoint: String,
    /// Region used when signing requests.
    pub region: String,
    /// Bucket that holds the blobs.
    pub bucket: String,
    /// Key prefix placed before `blobs/`; empty for the bucket root.
    pub prefix: String,
    /// Address buckets as `endpoint/bucket/key` instead of `bucket.endpoint/key`.
    pub path_style: bool,
    /// Bytes buffered per upload part; objects larger than this use multipart upload.
    pub part_size: u64,
    /// Access key ID.
    pub access_key: String,
    /// Secret access key; never printed.
    pub secret_key: String,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("path_style", &self.path_style)
            .field("part_size", &self.part_size)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// Blob store backed by an S3-compatible bucket.
#[derive(Clone)]
pub struct S3Store {
    pub(crate) bucket: Bucket,
    pub(crate) credentials: Credentials,
    pub(crate) prefix: String,
    pub(crate) part_size: u64,
    pub(crate) client: reqwest::Client,
}

impl fmt::Debug for S3Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Store")
            .field("bucket", &self.bucket.name())
            .field("prefix", &self.prefix)
            .field("part_size", &self.part_size)
            .finish_non_exhaustive()
    }
}

impl S3Store {
    /// Validate `config` and build a store. Makes no request to the server.
    pub fn new(config: S3Config) -> Result<Self> {
        if config.part_size == 0 {
            return Err(StorageError::Backend("part size must be positive".into()));
        }
        let endpoint = Url::parse(&config.endpoint).map_err(|_| invalid_endpoint())?;
        let style = if config.path_style {
            UrlStyle::Path
        } else {
            UrlStyle::VirtualHost
        };
        let bucket = Bucket::new(endpoint, style, config.bucket, config.region)
            .map_err(|_| invalid_endpoint())?;
        Ok(Self {
            bucket,
            credentials: Credentials::new(config.access_key, config.secret_key),
            prefix: normalize_prefix(&config.prefix),
            part_size: config.part_size,
            client: crate::s3_http::build_client()?,
        })
    }

    /// Size of the blob at `digest`, or `None` when absent.
    async fn head_size(&self, digest: &Digest) -> Result<Option<u64>> {
        let url = self
            .bucket
            .head_object(Some(&self.credentials), &blob_key(&self.prefix, digest))
            .sign(PRESIGN_FOR);
        let resp = send(|| self.client.head(url.clone())).await?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(None),
            status if status.is_success() => content_length(&resp).map(Some),
            _ => Err(backend_error("head", resp).await),
        }
    }

    /// Ranged GET of an already sized blob; the caller resolved `window` against `size`.
    async fn ranged_get(&self, digest: &Digest, window: Range<u64>) -> Result<ByteStream> {
        let url = self
            .bucket
            .get_object(Some(&self.credentials), &blob_key(&self.prefix, digest))
            .sign(PRESIGN_FOR);
        let range = format!("bytes={}-{}", window.start, window.end - 1);
        let resp = send(|| self.client.get(url.clone()).header(RANGE, range.clone())).await?;
        match resp.status() {
            StatusCode::PARTIAL_CONTENT => Ok(body_stream(resp)),
            StatusCode::NOT_FOUND => Err(StorageError::NotFound(*digest)),
            _ => Err(backend_error("get", resp).await),
        }
    }

    /// One `ListObjectsV2` page under the S3 key prefix `s3_prefix`.
    async fn list_page(
        &self,
        s3_prefix: &str,
        token: Option<&str>,
    ) -> Result<ListObjectsV2Response> {
        let mut action = self.bucket.list_objects_v2(Some(&self.credentials));
        action.with_prefix(s3_prefix.to_owned());
        if let Some(token) = token {
            action.with_continuation_token(token.to_owned());
        }
        let url = action.sign(PRESIGN_FOR);
        let resp = send(|| self.client.get(url.clone())).await?;
        if !resp.status().is_success() {
            return Err(backend_error("list", resp).await);
        }
        let body = resp.text().await.map_err(transport)?;
        ListObjectsV2::parse_response(&body)
            .map_err(|_| StorageError::Backend("list: unreadable response".into()))
    }
}

#[async_trait]
impl BlobStore for S3Store {
    async fn put(&self, expected: &Digest, data: ByteStream) -> Result<u64> {
        s3_upload::put(self, expected, data).await
    }

    async fn get(&self, digest: &Digest, range: Option<Range<u64>>) -> Result<ByteStream> {
        ensure_blake3(digest)?;
        let size = self
            .head_size(digest)
            .await?
            .ok_or(StorageError::NotFound(*digest))?;
        let window = resolve_range(range, size)?;
        if window.is_empty() {
            return Ok(bytes_stream(Vec::new()));
        }
        self.ranged_get(digest, window).await
    }

    async fn head(&self, digest: &Digest) -> Result<Option<u64>> {
        ensure_blake3(digest)?;
        self.head_size(digest).await
    }

    async fn delete(&self, digest: &Digest) -> Result<()> {
        ensure_blake3(digest)?;
        let url = self
            .bucket
            .delete_object(Some(&self.credentials), &blob_key(&self.prefix, digest))
            .sign(PRESIGN_FOR);
        let resp = send(|| self.client.delete(url.clone())).await?;
        match resp.status() {
            StatusCode::NO_CONTENT | StatusCode::OK | StatusCode::NOT_FOUND => Ok(()),
            _ => Err(backend_error("delete", resp).await),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Digest>> {
        if !is_lower_hex_prefix(prefix) {
            return Ok(Vec::new());
        }
        let root = format!("{}blobs/blake3/", self.prefix);
        let s3_prefix = list_key_prefix(&root, prefix);
        let mut found = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.list_page(&s3_prefix, token.as_deref()).await?;
            found.extend(
                page.contents
                    .iter()
                    .filter_map(|object| digest_from_key(&root, &object.key, prefix)),
            );
            match page.next_continuation_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        found.sort();
        Ok(found)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            presigned_urls: false,
            multipart: true,
            atomic_rename: false,
            max_object_size: Some(MAX_OBJECT_SIZE),
        }
    }

    async fn probe(&self) -> Result<()> {
        let mut action = self.bucket.list_objects_v2(Some(&self.credentials));
        action.with_max_keys(1);
        let url = action.sign(PRESIGN_FOR);
        let resp = send(|| self.client.get(url.clone())).await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(backend_error("probe", resp).await)
        }
    }
}

/// Error for an endpoint or bucket name that cannot be used; never echoes the value.
fn invalid_endpoint() -> StorageError {
    StorageError::Backend("endpoint or bucket is not a valid http or https location".into())
}

/// Content-Length of a response, required for a HEAD answer.
fn content_length(resp: &reqwest::Response) -> Result<u64> {
    resp.headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or_else(|| StorageError::Backend("head: missing Content-Length".into()))
}

/// A key prefix ends in exactly one `/` and has no leading `/`; an empty prefix stays empty.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// Object key of the blob for `digest`: `{prefix}blobs/blake3/{aa}/{hex}`.
pub(crate) fn blob_key(prefix: &str, digest: &Digest) -> String {
    let hex = digest.hex();
    format!("{prefix}blobs/blake3/{}/{hex}", &hex[..2])
}

/// S3 key prefix to list for a hex `prefix` under `root` (which ends in `blobs/blake3/`).
fn list_key_prefix(root: &str, prefix: &str) -> String {
    if prefix.len() >= 2 {
        format!("{root}{}/{prefix}", &prefix[..2])
    } else {
        format!("{root}{prefix}")
    }
}

/// The digest named by `key` if it has the canonical `root/{aa}/{hex}` shape and matches `prefix`.
fn digest_from_key(root: &str, key: &str, prefix: &str) -> Option<Digest> {
    let rest = key.strip_prefix(root)?;
    let (fanout, hex) = rest.split_once('/')?;
    if hex.len() != 64 || hex.get(..2)? != fanout || !hex.starts_with(prefix) {
        return None;
    }
    let digest = Digest::from_hex(Algorithm::Blake3, hex).ok()?;
    (digest.hex() == hex).then_some(digest)
}

/// Whether a prefix is empty or lowercase hex no longer than a digest.
fn is_lower_hex_prefix(prefix: &str) -> bool {
    prefix.len() <= 64
        && prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> S3Config {
        S3Config {
            endpoint: "https://s3.example.internal".into(),
            region: "us-east-1".into(),
            bucket: "models".into(),
            prefix: String::new(),
            path_style: true,
            part_size: 32 * 1024 * 1024,
            access_key: "AKIAEXAMPLE".into(),
            secret_key: "super-secret-value".into(),
        }
    }

    #[test]
    fn prefix_is_normalized_to_one_trailing_slash() {
        assert_eq!(normalize_prefix(""), "");
        assert_eq!(normalize_prefix("/"), "");
        assert_eq!(normalize_prefix("team"), "team/");
        assert_eq!(normalize_prefix("team/"), "team/");
        assert_eq!(normalize_prefix("/team//"), "team/");
        assert_eq!(normalize_prefix("a/b"), "a/b/");
    }

    #[test]
    fn blob_key_uses_the_fanout_and_prefix() {
        let digest = Digest::blake3_of(b"model bytes");
        let hex = digest.hex();
        assert_eq!(
            blob_key("", &digest),
            format!("blobs/blake3/{}/{hex}", &hex[..2])
        );
        assert_eq!(
            blob_key("team/", &digest),
            format!("team/blobs/blake3/{}/{hex}", &hex[..2])
        );
    }

    #[test]
    fn list_prefix_narrows_to_the_fanout_when_two_hex_digits_are_known() {
        let root = "team/blobs/blake3/";
        assert_eq!(list_key_prefix(root, ""), root);
        assert_eq!(list_key_prefix(root, "a"), format!("{root}a"));
        assert_eq!(list_key_prefix(root, "abc"), format!("{root}ab/abc"));
    }

    #[test]
    fn digest_from_key_accepts_only_canonical_keys() {
        let root = "blobs/blake3/";
        let digest = Digest::blake3_of(b"listed");
        let hex = digest.hex();
        let good = format!("{root}{}/{hex}", &hex[..2]);
        assert_eq!(digest_from_key(root, &good, ""), Some(digest));
        assert_eq!(digest_from_key(root, &good, &hex[..5]), Some(digest));
        assert_eq!(digest_from_key(root, &good, "zz"), None);
        let wrong_fanout = format!("{root}00/{hex}");
        assert_eq!(digest_from_key(root, &wrong_fanout, ""), None);
        assert_eq!(digest_from_key(root, &format!("{root}{hex}"), ""), None);
        assert_eq!(digest_from_key(root, "other/prefix/x", ""), None);
        let upper = format!("{root}{}/{}", &hex[..2], hex.to_uppercase());
        assert_eq!(digest_from_key(root, &upper, ""), None);
    }

    #[test]
    fn lower_hex_prefix_check_refuses_everything_else() {
        assert!(is_lower_hex_prefix(""));
        assert!(is_lower_hex_prefix("0af9"));
        assert!(!is_lower_hex_prefix("../"));
        assert!(!is_lower_hex_prefix("AB"));
        assert!(!is_lower_hex_prefix(&"a".repeat(65)));
    }

    #[test]
    fn config_debug_never_shows_keys() {
        let text = format!("{:?}", config());
        assert!(!text.contains("super-secret-value"));
        assert!(!text.contains("AKIAEXAMPLE"));
        assert!(text.contains("models"));
    }

    #[test]
    fn store_debug_never_shows_keys() {
        let store = S3Store::new(config()).unwrap();
        let text = format!("{store:?}");
        assert!(!text.contains("super-secret-value"));
        assert!(!text.contains("AKIAEXAMPLE"));
        assert!(text.contains("models"));
    }

    #[test]
    fn new_validates_endpoint_part_size_and_keeps_prefix_normalized() {
        let mut bad_part = config();
        bad_part.part_size = 0;
        assert!(S3Store::new(bad_part).is_err());

        let mut bad_endpoint = config();
        bad_endpoint.endpoint = "ftp://nope.example".into();
        let err = S3Store::new(bad_endpoint).unwrap_err();
        assert!(!err.to_string().contains("nope.example"));

        let mut prefixed = config();
        prefixed.prefix = "/archive//".into();
        let store = S3Store::new(prefixed).unwrap();
        assert_eq!(store.prefix, "archive/");
    }

    #[test]
    fn capabilities_describe_proxied_multipart_storage() {
        let store = S3Store::new(config()).unwrap();
        let caps = store.capabilities();
        assert!(caps.multipart);
        assert!(!caps.atomic_rename);
        assert!(!caps.presigned_urls);
        assert_eq!(caps.max_object_size, Some(5 * 1024 * 1024 * 1024 * 1024));
    }
}
