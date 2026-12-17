// SPDX-License-Identifier: Apache-2.0
//! Tests for the content-addressed cache layout and the install step.

use std::fs;
use std::path::PathBuf;

use kipu_core::Digest;

use crate::cache::BlobCache;

#[test]
fn blobs_and_staging_files_follow_the_documented_layout() {
    let cache = BlobCache::new(PathBuf::from("/cache/root"));
    let digest = Digest::blake3_of(b"hello");
    let hex = digest.hex();
    assert_eq!(
        cache.blob_path(&digest),
        PathBuf::from(format!("/cache/root/blobs/blake3/{}/{hex}", &hex[..2]))
    );
    assert_eq!(
        cache.partial_path(&digest),
        PathBuf::from(format!("/cache/root/tmp/{hex}.part"))
    );
}

#[tokio::test]
async fn install_moves_a_download_into_place_read_only() {
    let root = tempfile::tempdir().expect("temp dir");
    let cache = BlobCache::new(root.path().to_path_buf());
    let digest = Digest::blake3_of(b"payload");
    cache.ensure_staging_dir().await.expect("staging dir");
    let partial = cache.partial_path(&digest);
    fs::write(&partial, b"payload").expect("write the staged file");
    assert!(!cache.contains(&digest).await);

    let installed = cache.install(&partial, &digest).await.expect("install");

    assert!(cache.contains(&digest).await);
    assert_eq!(fs::read(&installed).expect("read"), b"payload");
    assert!(!partial.exists());
    assert!(fs::metadata(&installed)
        .expect("metadata")
        .permissions()
        .readonly());
}
