// SPDX-License-Identifier: Apache-2.0
//! Local-path backend: blobs at `{root}/blobs/blake3/{aa}/{bb}/{hex}`, staged in `{root}/tmp`.

use std::io::{self, ErrorKind, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures::StreamExt;
use kipu_core::{Algorithm, Digest};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::{
    ensure_blake3, resolve_range, BlobStore, ByteStream, Capabilities, Result, StorageError,
};

/// Chunk size used when streaming blobs out of the store.
const CHUNK_SIZE: usize = 64 * 1024;

/// Blob store rooted at a local or mounted directory.
#[derive(Debug, Clone)]
pub struct LocalStore {
    blobs: PathBuf,
    staging: PathBuf,
}

impl LocalStore {
    /// Open or create a store rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let blobs = root.join("blobs").join("blake3");
        let staging = root.join("tmp");
        std::fs::create_dir_all(&blobs)?;
        std::fs::create_dir_all(&staging)?;
        Ok(Self { blobs, staging })
    }

    /// Whether a store at `root` holds anything. Creates nothing, unlike [`LocalStore::new`], so an
    /// unmounted disk can be told from a store in use.
    #[must_use]
    pub fn holds_blobs(root: &Path) -> bool {
        std::fs::read_dir(root.join("blobs").join("blake3"))
            .is_ok_and(|mut entries| entries.next().is_some())
    }

    /// Remove staged files at least `older_than` old, returning how many were removed.
    pub async fn sweep_tmp(&self, older_than: Duration) -> Result<u64> {
        let now = SystemTime::now();
        let mut removed = 0;
        for path in entries(&self.staging, Kind::File).await? {
            let stale = is_older_than(&path, now, older_than).await?;
            if stale && missing_as_none(fs::remove_file(&path).await)?.is_some() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Directory holding the blob for `digest`: `{blobs}/{aa}/{bb}`.
    fn fanout_dir(&self, digest: &Digest) -> PathBuf {
        let hex = digest.hex();
        self.blobs.join(&hex[..2]).join(&hex[2..4])
    }

    /// Final path of the blob for `digest`, built only from its hex form.
    fn blob_path(&self, digest: &Digest) -> PathBuf {
        self.fanout_dir(digest).join(digest.hex())
    }

    /// A fresh, unique staging path inside `{root}/tmp`.
    fn staging_path(&self) -> PathBuf {
        self.staging.join(format!("{}.part", Uuid::now_v7()))
    }

    /// Write, verify and publish one upload; the caller cleans up the staging file.
    async fn stage(&self, expected: &Digest, data: ByteStream, tmp: &Path) -> Result<u64> {
        let (size, actual) = stream_to_file(tmp, data).await?;
        if actual != *expected {
            return Err(StorageError::DigestMismatch {
                expected: *expected,
                actual,
            });
        }
        self.publish(tmp, expected).await?;
        Ok(size)
    }

    /// Rename a verified staging file into place; an existing blob is kept as is.
    async fn publish(&self, tmp: &Path, digest: &Digest) -> Result<()> {
        let dest = self.blob_path(digest);
        if fs::try_exists(&dest).await? {
            return Ok(());
        }
        let parent = self.fanout_dir(digest);
        fs::create_dir_all(&parent).await?;
        fs::rename(tmp, &dest).await?;
        sync_dir(&parent).await;
        Ok(())
    }

    /// Open the blob file, mapping a missing file to `NotFound`.
    async fn open_blob(&self, digest: &Digest) -> Result<File> {
        match File::open(self.blob_path(digest)).await {
            Ok(file) => Ok(file),
            Err(err) if err.kind() == ErrorKind::NotFound => Err(StorageError::NotFound(*digest)),
            Err(err) => Err(err.into()),
        }
    }
}

#[async_trait]
impl BlobStore for LocalStore {
    async fn put(&self, expected: &Digest, data: ByteStream) -> Result<u64> {
        ensure_blake3(expected)?;
        let tmp = self.staging_path();
        let result = self.stage(expected, data, &tmp).await;
        remove_quietly(&tmp).await;
        result
    }

    async fn get(&self, digest: &Digest, range: Option<Range<u64>>) -> Result<ByteStream> {
        ensure_blake3(digest)?;
        let mut file = self.open_blob(digest).await?;
        let size = file.metadata().await?.len();
        let window = resolve_range(range, size)?;
        file.seek(SeekFrom::Start(window.start)).await?;
        let reader = file.take(window.end.saturating_sub(window.start));
        let stream: ByteStream = Box::pin(ReaderStream::with_capacity(reader, CHUNK_SIZE));
        Ok(stream)
    }

    async fn head(&self, digest: &Digest) -> Result<Option<u64>> {
        ensure_blake3(digest)?;
        let meta = missing_as_none(fs::metadata(self.blob_path(digest)).await)?;
        Ok(meta.map(|m| m.len()))
    }

    async fn delete(&self, digest: &Digest) -> Result<()> {
        ensure_blake3(digest)?;
        missing_as_none(fs::remove_file(self.blob_path(digest)).await)?;
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Digest>> {
        if !is_lower_hex_prefix(prefix) {
            return Ok(Vec::new());
        }
        let mut found = Vec::new();
        for first in matching_dirs(&self.blobs, prefix, 0).await? {
            for second in matching_dirs(&first, prefix, 2).await? {
                found.extend(leaf_digests(&second, prefix).await?);
            }
        }
        found.sort();
        Ok(found)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            presigned_urls: false,
            multipart: false,
            atomic_rename: true,
            max_object_size: None,
        }
    }

    async fn probe(&self) -> Result<()> {
        fs::metadata(&self.blobs).await?;
        fs::metadata(&self.staging).await?;
        Ok(())
    }
}

/// Create the staging file, stream `data` into it while hashing, and fsync it. The file is closed
/// when this returns, also after a failure: a network share cannot delete a file that is open.
async fn stream_to_file(path: &Path, data: ByteStream) -> Result<(u64, Digest)> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await?;
    let written = write_hashed(&mut file, data).await;
    // Dropping an async file leaves the close to a background thread; this waits for it.
    drop(file.into_std().await);
    written
}

/// Write `data` to `file`, fsync it, and return the size and digest of what was written.
async fn write_hashed(file: &mut File, mut data: ByteStream) -> Result<(u64, Digest)> {
    let mut hasher = blake3::Hasher::new();
    let mut size = 0u64;
    while let Some(chunk) = data.next().await {
        let chunk = chunk?;
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
        size += chunk.len() as u64;
    }
    file.flush().await?;
    file.sync_all().await?;
    let digest = Digest::new(Algorithm::Blake3, *hasher.finalize().as_bytes());
    Ok((size, digest))
}

/// Best-effort fsync of a directory so a rename survives a crash.
async fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir).await {
        let _ = handle.sync_all().await;
    }
}

/// Delete a file, ignoring any failure (used for staging cleanup).
async fn remove_quietly(path: &Path) {
    let _ = fs::remove_file(path).await;
}

/// Map a missing file to `None`, keeping every other error.
fn missing_as_none<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Whether a file's modification time is at least `older_than` before `now`.
async fn is_older_than(path: &Path, now: SystemTime, older_than: Duration) -> Result<bool> {
    let Some(meta) = missing_as_none(fs::metadata(path).await)? else {
        return Ok(false);
    };
    let modified = meta.modified()?;
    Ok(now
        .duration_since(modified)
        .is_ok_and(|age| age >= older_than))
}

/// What a directory listing should keep.
#[derive(Clone, Copy)]
enum Kind {
    Dir,
    File,
}

/// Paths of the directory entries of `dir` that match `kind`; vanished entries are skipped.
async fn entries(dir: &Path, kind: Kind) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut reader = fs::read_dir(dir).await?;
    while let Some(entry) = reader.next_entry().await? {
        let Some(file_type) = missing_as_none(entry.file_type().await)? else {
            continue;
        };
        let keep = match kind {
            Kind::Dir => file_type.is_dir(),
            Kind::File => file_type.is_file(),
        };
        if keep {
            out.push(entry.path());
        }
    }
    Ok(out)
}

/// Final path component as text; non-UTF-8 names become empty and never match.
fn name_of(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

/// Whether a prefix is empty or lowercase hex no longer than a digest.
fn is_lower_hex_prefix(prefix: &str) -> bool {
    prefix.len() <= 64
        && prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether the fanout component `name` (at hex offset `offset`) can lead to digests matching `prefix`.
fn could_contain(prefix: &str, offset: usize, name: &str) -> bool {
    prefix
        .get(offset..)
        .unwrap_or("")
        .bytes()
        .zip(name.bytes())
        .all(|(p, n)| p == n)
}

/// Fanout subdirectories of `dir` whose names can lead to digests matching `prefix`.
async fn matching_dirs(dir: &Path, prefix: &str, offset: usize) -> Result<Vec<PathBuf>> {
    Ok(entries(dir, Kind::Dir)
        .await?
        .into_iter()
        .filter(|path| could_contain(prefix, offset, name_of(path)))
        .collect())
}

/// Digests stored as files in a leaf fanout directory that start with `prefix`.
async fn leaf_digests(dir: &Path, prefix: &str) -> Result<Vec<Digest>> {
    Ok(entries(dir, Kind::File)
        .await?
        .iter()
        .filter_map(|path| Digest::from_hex(Algorithm::Blake3, name_of(path)).ok())
        .filter(|digest| digest.hex().starts_with(prefix))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use tempfile::TempDir;

    use super::*;
    use crate::conformance::run_conformance;
    use crate::{bytes_stream, chunked_stream, collect};

    const FIVE_MIB: usize = 5 * 1024 * 1024;

    fn fixture() -> (TempDir, LocalStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path()).unwrap();
        (dir, store)
    }

    fn data(len: usize) -> Vec<u8> {
        (0u8..=255).cycle().take(len).collect()
    }

    fn failing_stream() -> ByteStream {
        let items: Vec<io::Result<Bytes>> = vec![
            Ok(Bytes::from_static(b"partial")),
            Err(io::Error::other("client went away")),
        ];
        Box::pin(futures::stream::iter(items))
    }

    fn tmp_is_empty(store: &LocalStore) -> bool {
        std::fs::read_dir(&store.staging).unwrap().next().is_none()
    }

    async fn all_listed(store: &LocalStore) -> Vec<Digest> {
        store.list("").await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn conformance_passes_on_local_store() {
        let (_dir, store) = fixture();
        run_conformance(Arc::new(store)).await.unwrap();
    }

    #[test]
    fn capabilities_report_atomic_rename() {
        let (_dir, store) = fixture();
        let caps = store.capabilities();
        assert!(caps.atomic_rename);
        assert!(!caps.presigned_urls);
        assert!(!caps.multipart);
        assert_eq!(caps.max_object_size, None);
    }

    #[test]
    fn new_fails_when_root_is_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        assert!(LocalStore::new(&file).is_err());
    }

    #[tokio::test]
    async fn blob_lands_at_fanout_path_and_staging_is_empty() {
        let (dir, store) = fixture();
        let bytes = data(100);
        let digest = Digest::blake3_of(&bytes);
        store
            .put(&digest, bytes_stream(bytes.clone()))
            .await
            .unwrap();
        let hex = digest.hex();
        let expected = dir
            .path()
            .join("blobs/blake3")
            .join(&hex[..2])
            .join(&hex[2..4])
            .join(&hex);
        assert_eq!(std::fs::read(&expected).unwrap(), bytes);
        assert!(tmp_is_empty(&store));
    }

    #[tokio::test]
    async fn streams_five_mib_in_64k_chunks_and_reads_ranges() {
        let (_dir, store) = fixture();
        let bytes = data(FIVE_MIB);
        let digest = Digest::blake3_of(&bytes);
        let size = store
            .put(&digest, chunked_stream(&bytes, CHUNK_SIZE))
            .await
            .unwrap();
        assert_eq!(size, FIVE_MIB as u64);
        assert_eq!(store.head(&digest).await.unwrap(), Some(FIVE_MIB as u64));
        let full = collect(store.get(&digest, None).await.unwrap())
            .await
            .unwrap();
        assert_eq!(full, bytes);
        let across = 65_535..65_537;
        let slice = collect(store.get(&digest, Some(across.clone())).await.unwrap())
            .await
            .unwrap();
        assert_eq!(slice, bytes[65_535..65_537]);
        let tail = collect(
            store
                .get(&digest, Some(FIVE_MIB as u64 - 10..FIVE_MIB as u64))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(tail, bytes[FIVE_MIB - 10..]);
    }

    #[tokio::test]
    async fn get_yields_bounded_chunks_not_one_buffer() {
        let (_dir, store) = fixture();
        let bytes = data(FIVE_MIB);
        let digest = Digest::blake3_of(&bytes);
        store.put(&digest, bytes_stream(bytes)).await.unwrap();
        let mut body = store.get(&digest, None).await.unwrap();
        let mut chunks = 0;
        while let Some(chunk) = body.next().await {
            assert!(chunk.unwrap().len() <= CHUNK_SIZE);
            chunks += 1;
        }
        assert!(chunks > 1);
    }

    #[tokio::test]
    async fn mismatch_leaves_no_blob_and_no_staging_file() {
        let (_dir, store) = fixture();
        let claimed = Digest::blake3_of(b"what the client promised");
        let result = store
            .put(&claimed, bytes_stream(b"what was sent".to_vec()))
            .await;
        match result {
            Err(StorageError::DigestMismatch { expected, actual }) => {
                assert_eq!(expected, claimed);
                assert_eq!(actual, Digest::blake3_of(b"what was sent"));
            }
            other => panic!("expected DigestMismatch, got {other:?}"),
        }
        assert_eq!(store.head(&claimed).await.unwrap(), None);
        assert_eq!(all_listed(&store).await.len(), 0);
        assert!(tmp_is_empty(&store));
    }

    #[tokio::test]
    async fn wrong_bytes_for_existing_digest_are_rejected_and_original_kept() {
        let (_dir, store) = fixture();
        let good = data(64);
        let digest = Digest::blake3_of(&good);
        store
            .put(&digest, bytes_stream(good.clone()))
            .await
            .unwrap();
        let result = store.put(&digest, bytes_stream(vec![9; 64])).await;
        assert!(matches!(result, Err(StorageError::DigestMismatch { .. })));
        assert_eq!(store.head(&digest).await.unwrap(), Some(64));
        assert_eq!(
            collect(store.get(&digest, None).await.unwrap())
                .await
                .unwrap(),
            good
        );
    }

    #[tokio::test]
    async fn stream_error_mid_upload_cleans_staging() {
        let (_dir, store) = fixture();
        let digest = Digest::blake3_of(b"partial");
        let result = store.put(&digest, failing_stream()).await;
        assert!(matches!(result, Err(StorageError::Io(_))));
        assert_eq!(store.head(&digest).await.unwrap(), None);
        assert!(tmp_is_empty(&store));
    }

    #[tokio::test]
    async fn crash_leftover_is_never_listed_or_returned_and_sweep_removes_it() {
        let (_dir, store) = fixture();
        let full = data(4096);
        let digest = Digest::blake3_of(&full);
        let leftover = store.staging.join("crashed-upload.part");
        std::fs::write(&leftover, &full[..1000]).unwrap();

        assert_eq!(store.head(&digest).await.unwrap(), None);
        assert!(matches!(
            store.get(&digest, None).await,
            Err(StorageError::NotFound(_))
        ));
        assert!(!all_listed(&store).await.contains(&digest));
        assert!(leftover.exists());

        let fresh_kept = store.sweep_tmp(Duration::from_secs(3600)).await.unwrap();
        assert_eq!(fresh_kept, 0);
        assert!(leftover.exists());

        let removed = store.sweep_tmp(Duration::ZERO).await.unwrap();
        assert_eq!(removed, 1);
        assert!(!leftover.exists());
        assert!(tmp_is_empty(&store));
    }

    #[tokio::test]
    async fn junk_files_in_fanout_are_ignored_by_list() {
        let (dir, store) = fixture();
        let digest = Digest::blake3_of(b"real blob");
        store
            .put(&digest, bytes_stream(b"real blob".to_vec()))
            .await
            .unwrap();
        let fanout = dir.path().join("blobs/blake3/ab/cd");
        std::fs::create_dir_all(&fanout).unwrap();
        std::fs::write(fanout.join("not-a-digest"), b"junk").unwrap();
        std::fs::write(dir.path().join("blobs/blake3/stray-file"), b"junk").unwrap();
        assert_eq!(all_listed(&store).await, vec![digest]);
    }

    #[tokio::test]
    async fn list_prefix_narrows_by_hex_and_rejects_non_hex() {
        let (_dir, store) = fixture();
        let digest = Digest::blake3_of(b"listed");
        store
            .put(&digest, bytes_stream(b"listed".to_vec()))
            .await
            .unwrap();
        let hex = digest.hex();
        assert_eq!(store.list(&hex[..3]).await.unwrap(), vec![digest]);
        assert_eq!(store.list(&hex).await.unwrap(), vec![digest]);
        let other = if hex.starts_with('0') { "1" } else { "0" };
        assert_eq!(store.list(other).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn traversal_looking_input_cannot_reach_the_filesystem() {
        let (_dir, store) = fixture();
        for evil in ["../", "..", "/", "../../etc", "AB", "zz", "a/b"] {
            assert!(
                store.list(evil).await.unwrap().is_empty(),
                "prefix {evil:?}"
            );
        }
        assert!("blake3:../../../../etc/passwd".parse::<Digest>().is_err());
        assert!("blake3:../evil".parse::<Digest>().is_err());
    }

    #[tokio::test]
    async fn sha256_keys_are_unsupported_for_every_operation() {
        let (_dir, store) = fixture();
        let sha = Digest::sha256_of(b"sha");
        assert!(matches!(
            store.put(&sha, bytes_stream(b"sha".to_vec())).await,
            Err(StorageError::Unsupported)
        ));
        assert!(matches!(
            store.head(&sha).await,
            Err(StorageError::Unsupported)
        ));
        assert!(matches!(
            store.get(&sha, None).await,
            Err(StorageError::Unsupported)
        ));
        assert!(matches!(
            store.delete(&sha).await,
            Err(StorageError::Unsupported)
        ));
    }

    #[tokio::test]
    async fn missing_blob_is_absent_and_delete_is_idempotent() {
        let (_dir, store) = fixture();
        let digest = Digest::blake3_of(b"never stored");
        assert_eq!(store.head(&digest).await.unwrap(), None);
        assert!(matches!(
            store.get(&digest, None).await,
            Err(StorageError::NotFound(_))
        ));
        store.delete(&digest).await.unwrap();
        store.delete(&digest).await.unwrap();
    }

    #[tokio::test]
    async fn out_of_bounds_range_on_local_blob_is_rejected() {
        let (_dir, store) = fixture();
        let bytes = data(10);
        let digest = Digest::blake3_of(&bytes);
        store.put(&digest, bytes_stream(bytes)).await.unwrap();
        assert!(matches!(
            store.get(&digest, Some(8..11)).await,
            Err(StorageError::RangeNotSatisfiable)
        ));
        let empty_at_end = collect(store.get(&digest, Some(10..10)).await.unwrap())
            .await
            .unwrap();
        assert_eq!(empty_at_end.len(), 0);
    }
}
