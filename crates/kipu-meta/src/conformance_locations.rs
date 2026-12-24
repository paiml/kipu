// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for blobs that live on several backends: recorded locations, the commit
//! check, purging, revival and per-backend totals. Called from `run_conformance`.

use kipu_core::{Digest, EntityId, Visibility};

use crate::conformance::{
    blob_record, check, commit, ctx, head, new_account, request, stage, MAIN,
};
use crate::{BackendTotals, BlobRecord, MetaError, MetadataStore, NewRepo};

const AT: &str = "2026-12-16T11:30:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = store
        .create_account(new_account("locations"))
        .await
        .map_err(ctx("locations account"))?;
    same_digest_on_two_backends(store).await?;
    commits_need_a_location_on_their_backend(store, owner.id).await?;
    purge_clears_every_location(store).await?;
    revival_keeps_only_the_new_location(store).await?;
    totals_are_counted_per_backend(store).await
}

/// A blob record for `data` that is located on `backend`.
fn at(backend: &str, data: &[u8]) -> BlobRecord {
    BlobRecord {
        backend: backend.to_owned(),
        ..blob_record(data)
    }
}

/// A private repository in the `locations` namespace on `backend`.
fn repo_on(name: &str, backend: &str) -> NewRepo {
    NewRepo {
        namespace: "locations".to_owned(),
        name: name.to_owned(),
        visibility: Visibility::Private,
        storage_backend: backend.to_owned(),
    }
}

/// Whether a store call was refused as invalid input.
fn refused<T>(result: &crate::Result<T>) -> bool {
    matches!(result, Err(MetaError::Invalid(_)))
}

/// Blob, bytes and repository counts of one backend; zeros when it is not listed.
fn counts(totals: &[BackendTotals], backend: &str) -> (u64, u64, u64) {
    totals
        .iter()
        .find(|t| t.backend == backend)
        .map_or((0, 0, 0), |t| (t.blobs, t.bytes, t.repos))
}

async fn same_digest_on_two_backends<S: MetadataStore>(store: &S) -> Result<(), String> {
    let data = b"shared weights";
    let digest = Digest::blake3_of(data);
    store
        .put_blob_record(at("local", data))
        .await
        .map_err(ctx("record on local"))?;
    store
        .put_blob_record(at("archive", data))
        .await
        .map_err(ctx("record on archive"))?;
    let backends = store
        .blob_backends(digest)
        .await
        .map_err(ctx("blob backends"))?;
    check(
        backends == ["local", "archive"],
        "a blob lists the backend it was first recorded on first",
    )?;
    let archived = store
        .blob_on(digest, "archive")
        .await
        .map_err(ctx("blob on archive"))?;
    check(
        archived == Some(at("archive", data)),
        "a blob is found on each backend that holds it",
    )?;
    let elsewhere = store
        .blob_on(digest, "elsewhere")
        .await
        .map_err(ctx("blob on elsewhere"))?;
    check(
        elsewhere.is_none(),
        "a blob is not found on a backend without it",
    )
}

async fn commits_need_a_location_on_their_backend<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let data = b"cold weights";
    let cold = store
        .create_repo(repo_on("cold", "cold"))
        .await
        .map_err(ctx("cold repo"))?;
    let entry = stage(store, "weights.bin", data).await?;
    let req = request(cold.id, MAIN, None, "cold first", owner, vec![entry]);
    let revision = req.revision_id;
    let refusal = store.commit_revision(req.clone()).await;
    check(
        refused(&refusal),
        "a commit is refused while its blob is not located on the repository backend",
    )?;
    store
        .put_blob_record(at("cold", data))
        .await
        .map_err(ctx("record on cold"))?;
    commit(store, req).await?;
    let moved = head(store, cold.id, MAIN).await?;
    check(
        moved == Some(revision),
        "the same commit succeeds once the blob is located on the backend",
    )
}

async fn purge_clears_every_location<S: MetadataStore>(store: &S) -> Result<(), String> {
    let data = b"purged weights";
    let digest = Digest::blake3_of(data);
    store
        .put_blob_record(at("local", data))
        .await
        .map_err(ctx("record on local"))?;
    store
        .put_blob_record(at("archive", data))
        .await
        .map_err(ctx("record on archive"))?;
    let done = store
        .purge_blob(digest, "licence withdrawn", AT, true)
        .await
        .map_err(ctx("purge"))?;
    check(done, "a blob on two backends is purged")?;
    let backends = store
        .blob_backends(digest)
        .await
        .map_err(ctx("backends after purge"))?;
    check(backends.is_empty(), "a purge removes every location")?;
    for backend in ["local", "archive"] {
        let found = store
            .blob_on(digest, backend)
            .await
            .map_err(ctx("blob on after purge"))?;
        check(found.is_none(), "a purged blob is not found on any backend")?;
    }
    let exists = store
        .blob_exists(digest)
        .await
        .map_err(ctx("blob_exists after purge"))?;
    check(!exists, "a purged blob no longer counts as present")
}

async fn revival_keeps_only_the_new_location<S: MetadataStore>(store: &S) -> Result<(), String> {
    let data = b"revived weights";
    let digest = Digest::blake3_of(data);
    store
        .put_blob_record(at("local", data))
        .await
        .map_err(ctx("record on local"))?;
    store
        .purge_blob(digest, "withdrawn", AT, false)
        .await
        .map_err(ctx("purge before revival"))?;
    store
        .put_blob_record(at("fresh", data))
        .await
        .map_err(ctx("revive on fresh"))?;
    let backends = store
        .blob_backends(digest)
        .await
        .map_err(ctx("backends after revival"))?;
    check(
        backends == ["fresh"],
        "a revived blob keeps only the new location",
    )?;
    let old = store
        .blob_on(digest, "local")
        .await
        .map_err(ctx("blob on local after revival"))?;
    check(
        old.is_none(),
        "the location before the purge is not restored",
    )?;
    let exists = store
        .blob_exists(digest)
        .await
        .map_err(ctx("blob_exists after revival"))?;
    check(exists, "a revived blob is present again")
}

async fn totals_are_counted_per_backend<S: MetadataStore>(store: &S) -> Result<(), String> {
    let before = store.backend_totals().await.map_err(ctx("totals before"))?;
    let one: &[u8] = b"totals one";
    let two: &[u8] = b"totals two, longer";
    store
        .put_blob_record(at("totals-a", one))
        .await
        .map_err(ctx("record one"))?;
    store
        .put_blob_record(at("totals-a", two))
        .await
        .map_err(ctx("record two on totals-a"))?;
    store
        .put_blob_record(at("totals-b", two))
        .await
        .map_err(ctx("record two on totals-b"))?;
    store
        .create_repo(repo_on("totals", "totals-b"))
        .await
        .map_err(ctx("totals repo"))?;
    store
        .create_repo(repo_on("idle", "idle-only"))
        .await
        .map_err(ctx("idle repo"))?;
    let after = store.backend_totals().await.map_err(ctx("totals after"))?;
    let (a0, ab0, ar0) = counts(&before, "totals-a");
    let (a1, ab1, ar1) = counts(&after, "totals-a");
    check(
        a1 == a0 + 2 && ab1 == ab0 + (one.len() + two.len()) as u64 && ar1 == ar0,
        "a backend counts the blobs and bytes located on it",
    )?;
    let (b0, bb0, br0) = counts(&before, "totals-b");
    let (b1, bb1, br1) = counts(&after, "totals-b");
    check(
        b1 == b0 + 1 && bb1 == bb0 + two.len() as u64 && br1 == br0 + 1,
        "a backend counts its repositories alongside its blobs",
    )?;
    check(
        counts(&after, "idle-only") == (0, 0, 1),
        "a backend used only by a repository is listed",
    )
}
