// SPDX-License-Identifier: Apache-2.0
//! Integrity check: compare what the database lists with what each backend holds.
//!
//! The check only reads. It never changes a file on a backend or a row in the database.

use std::collections::HashSet;
use std::io;

use futures::StreamExt;
use kipu_core::wire_jobs::{FsckProblem, FsckReport, FsckStorage};
use kipu_core::{Algorithm, Digest};
use kipu_meta::{BlobRecord, MetaError};
use kipu_storage::BlobStore;

use crate::state::AppState;

/// Most damaged files listed per backend. Further ones are only counted.
const PROBLEM_LIMIT: usize = 200;
/// Most model names given for one damaged file.
const MODEL_LIMIT: usize = 20;
/// What a report says when a backend could not list its files.
const LIST_FAILED: &str = "The backend could not list its files. See the server log.";

/// What is wrong with one file that the database lists on a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Damage {
    /// The backend does not hold the file.
    Missing,
    /// The file has another size than recorded.
    WrongSize,
    /// The bytes do not match the digest.
    Corrupt,
    /// The backend failed to read the file.
    Unreadable,
}

impl Damage {
    /// The word the report uses for this damage.
    fn name(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::WrongSize => "wrong_size",
            Self::Corrupt => "corrupt",
            Self::Unreadable => "unreadable",
        }
    }

    /// The counter of this damage on `out`.
    fn counter(self, out: &mut FsckStorage) -> &mut u64 {
        match self {
            Self::Missing => &mut out.missing,
            Self::WrongSize => &mut out.wrong_size,
            Self::Corrupt => &mut out.corrupt,
            Self::Unreadable => &mut out.unreadable,
        }
    }
}

/// Check every backend, or only `storage`. Backends that cannot be listed report an error and
/// the others are checked anyway. With `quick`, files are compared by name and size only.
pub(crate) async fn check(
    state: &AppState,
    storage: Option<&str>,
    quick: bool,
) -> Result<FsckReport, MetaError> {
    let mut report = FsckReport {
        quick,
        storages: Vec::new(),
    };
    for (name, store) in state.blobs.iter() {
        if storage.is_some_and(|only| only != name) {
            continue;
        }
        let checked = check_backend(state, name, store.as_ref(), quick).await?;
        report.storages.push(checked);
    }
    Ok(report)
}

/// Compare the files of one backend with the locations the database records for it.
async fn check_backend(
    state: &AppState,
    name: &str,
    store: &dyn BlobStore,
    quick: bool,
) -> Result<FsckStorage, MetaError> {
    let mut out = FsckStorage {
        storage: name.to_owned(),
        ..FsckStorage::default()
    };
    let listed = match store.list("").await {
        Ok(listed) => listed,
        Err(err) => {
            tracing::error!(error = %err, storage = name, "listing a backend failed");
            out.error = Some(LIST_FAILED.to_owned());
            return Ok(out);
        }
    };
    let located = state.meta.located_blobs(name).await?;
    let present: HashSet<Digest> = listed.iter().copied().collect();
    let recorded: HashSet<Digest> = located.iter().map(|record| record.blake3).collect();
    out.untracked = listed.iter().filter(|d| !recorded.contains(d)).count() as u64;
    for record in &located {
        if present.contains(&record.blake3) {
            out.checked.add(record.size);
            check_present(state, &mut out, store, record, quick).await?;
        } else {
            report_damage(state, &mut out, Damage::Missing, record).await?;
        }
    }
    Ok(out)
}

/// Check one file that the backend lists: its size, and unless `quick`, its bytes.
async fn check_present(
    state: &AppState,
    out: &mut FsckStorage,
    store: &dyn BlobStore,
    record: &BlobRecord,
    quick: bool,
) -> Result<(), MetaError> {
    let damage = match store.head(&record.blake3).await {
        Ok(None) => Some(Damage::Missing),
        Ok(Some(size)) if size != record.size => Some(Damage::WrongSize),
        Ok(Some(_)) if quick => None,
        Ok(Some(_)) => verify_bytes(store, &record.blake3).await,
        Err(err) => {
            tracing::error!(error = %err, storage = %out.storage, "reading a file failed");
            Some(Damage::Unreadable)
        }
    };
    match damage {
        Some(damage) => report_damage(state, out, damage, record).await,
        None => Ok(()),
    }
}

/// Stream the file through BLAKE3 and compare its digest. `None` when the bytes are right.
async fn verify_bytes(store: &dyn BlobStore, expected: &Digest) -> Option<Damage> {
    match hash_stream(store, expected).await {
        Ok(actual) if actual == *expected => None,
        Ok(_) => Some(Damage::Corrupt),
        Err(err) => {
            tracing::error!(error = %err, "hashing a file failed");
            Some(Damage::Unreadable)
        }
    }
}

/// The BLAKE3 digest of a file, computed chunk by chunk.
async fn hash_stream(store: &dyn BlobStore, digest: &Digest) -> io::Result<Digest> {
    let mut stream = store.get(digest, None).await.map_err(io::Error::other)?;
    let mut hasher = blake3::Hasher::new();
    while let Some(chunk) = stream.next().await {
        hasher.update(&chunk?);
    }
    Ok(Digest::new(
        Algorithm::Blake3,
        *hasher.finalize().as_bytes(),
    ))
}

/// Count a damaged file and list it, unless the database no longer records it on this backend:
/// a blob purged or removed meanwhile is no problem.
async fn report_damage(
    state: &AppState,
    out: &mut FsckStorage,
    damage: Damage,
    record: &BlobRecord,
) -> Result<(), MetaError> {
    if state
        .meta
        .blob_on(record.blake3, &out.storage)
        .await?
        .is_none()
    {
        return Ok(());
    }
    *damage.counter(out) += 1;
    if out.problems.len() >= PROBLEM_LIMIT {
        out.omitted += 1;
        return Ok(());
    }
    let models = models_of(state, record.blake3).await?;
    out.problems.push(FsckProblem {
        kind: damage.name().to_owned(),
        blake3: record.blake3.hex(),
        models,
    });
    Ok(())
}

/// `namespace/name` of the models whose revisions list the blob, at most `MODEL_LIMIT`.
async fn models_of(state: &AppState, digest: Digest) -> Result<Vec<String>, MetaError> {
    let repos = state.meta.blob_repos(digest).await?;
    Ok(repos
        .into_iter()
        .take(MODEL_LIMIT)
        .map(|(namespace, name)| format!("{namespace}/{name}"))
        .collect())
}
