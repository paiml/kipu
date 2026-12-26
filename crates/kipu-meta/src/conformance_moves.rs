// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for moving a repository to another storage backend: the progress of a run,
//! the blobs that a repository lists, and the switch of its backend. Called from `run_conformance`,
//! through the store trait only.

use kipu_core::{Digest, EntityId, IdKind, Visibility};

use crate::conformance::{blob_record, check, ctx, head, new_account, request, FAR_FUTURE, MAIN};
use crate::{
    BackendSwitch, BlobRecord, EntryRow, JobKind, JobState, MetaError, MetadataStore, NewRepo,
    NewUpload, Upload, UploadState,
};

const NAMESPACE: &str = "moves";
const OLD: &str = "old";
const NEW: &str = "new";
const STARTED: &str = "2026-12-23T08:00:00Z";
const ENDED: &str = "2026-12-23T08:05:00Z";
/// A job number that no run has.
const NO_SUCH_JOB: u64 = 1 << 40;

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    store
        .interrupt_jobs(STARTED)
        .await
        .map_err(ctx("clear running jobs"))?;
    let owner = store
        .create_account(new_account(NAMESPACE))
        .await
        .map_err(ctx("moves account"))?
        .id;
    progress_is_kept_for_a_running_job(store).await?;
    repo_blobs_lists_each_present_file_once(store, owner).await?;
    switch_is_refused_while_files_are_missing(store, owner).await?;
    purged_files_do_not_block(store, owner).await?;
    switch_aborts_only_this_repositorys_uploads(store, owner).await
}

/// A blob record for `data` located on `backend`.
fn on(backend: &str, data: &[u8]) -> BlobRecord {
    BlobRecord {
        backend: backend.to_owned(),
        ..blob_record(data)
    }
}

/// The entry that lists `record` under `path`.
fn listed(path: &str, record: &BlobRecord) -> EntryRow {
    EntryRow {
        path: path.to_owned(),
        blake3: record.blake3,
        size: record.size,
        mode: "file".to_owned(),
    }
}

/// Record a blob on its backend.
async fn record<S: MetadataStore>(store: &S, blob: &BlobRecord) -> Result<(), String> {
    store
        .put_blob_record(blob.clone())
        .await
        .map_err(ctx("record blob"))
}

/// A private repository of the `moves` namespace on `backend`.
async fn repo<S: MetadataStore>(store: &S, name: &str, backend: &str) -> Result<EntityId, String> {
    let new = NewRepo {
        namespace: NAMESPACE.to_owned(),
        name: name.to_owned(),
        visibility: Visibility::Private,
        storage_backend: backend.to_owned(),
    };
    let created = store.create_repo(new).await.map_err(ctx("create repo"))?;
    Ok(created.id)
}

/// Commit a revision on the main branch of `repo` that lists `files`, after the current head.
async fn commit_files<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    owner: EntityId,
    label: &str,
    files: &[&BlobRecord],
) -> Result<Digest, String> {
    let expected = head(store, repo, MAIN).await?;
    let entries = files
        .iter()
        .enumerate()
        .map(|(n, blob)| listed(&format!("file{n}.bin"), blob))
        .collect();
    let req = request(repo, MAIN, expected, label, owner, entries);
    let revision = req.revision_id;
    store
        .commit_revision(req)
        .await
        .map_err(ctx("commit files"))?;
    Ok(revision)
}

/// An upload session of `repo` for `data`, lapsing after the far future.
fn upload(repo: EntityId, owner: EntityId, data: &[u8]) -> NewUpload {
    NewUpload {
        id: EntityId::generate(IdKind::Upload),
        repo_id: repo,
        account_id: owner,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
        size: data.len() as u64,
        backend: OLD.to_owned(),
        expires_at: FAR_FUTURE.to_owned(),
    }
}

/// Start a run that must be accepted.
async fn begin<S: MetadataStore>(store: &S) -> Result<u64, String> {
    store
        .start_job(JobKind::Move, "{}", "admin", STARTED)
        .await
        .map_err(ctx("start move"))?
        .ok_or_else(|| "a move was refused while none was running".to_owned())
}

async fn progress_is_kept_for_a_running_job<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = begin(store).await?;
    let first = r#"{"files":1}"#;
    check(
        store
            .set_job_progress(id, first)
            .await
            .map_err(ctx("progress"))?,
        "a running job takes its progress",
    )?;
    let running = store.get_job(id).await.map_err(ctx("get running job"))?;
    check(
        running.and_then(|job| job.progress).as_deref() == Some(first),
        "the progress of a running job is read back",
    )?;
    store
        .finish_job(id, JobState::Succeeded, "{}", ENDED)
        .await
        .map_err(ctx("finish move"))?;
    let refused = store
        .set_job_progress(id, r#"{"files":2}"#)
        .await
        .map_err(ctx("progress after end"))?;
    check(!refused, "an ended job takes no more progress")?;
    let ended = store.get_job(id).await.map_err(ctx("get ended job"))?;
    check(
        ended.and_then(|job| job.progress).as_deref() == Some(first),
        "an ended job keeps the progress it had",
    )?;
    let unknown = store
        .set_job_progress(NO_SUCH_JOB, first)
        .await
        .map_err(ctx("progress of unknown job"))?;
    check(!unknown, "an unknown job takes no progress")
}

async fn repo_blobs_lists_each_present_file_once<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let repo_id = repo(store, "listed", OLD).await?;
    let a = on(OLD, b"listed a");
    let b = on(OLD, b"listed b");
    let c = on(OLD, b"listed c");
    let gone = on(OLD, b"listed gone");
    for blob in [&a, &b, &c, &gone] {
        record(store, blob).await?;
    }
    commit_files(store, repo_id, owner, "listed-1", &[&a, &b]).await?;
    commit_files(store, repo_id, owner, "listed-2", &[&a, &c, &gone]).await?;
    store
        .purge_blob(gone.blake3, "withdrawn", STARTED, true)
        .await
        .map_err(ctx("purge listed blob"))?;
    let mut expected = vec![a, b, c];
    expected.sort_by_key(|blob| blob.blake3.hex());
    let found = store.repo_blobs(repo_id).await.map_err(ctx("repo blobs"))?;
    check(
        found == expected,
        "repo blobs lists each present file once over the revisions, without purged ones",
    )
}

async fn switch_is_refused_while_files_are_missing<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let repo_id = repo(store, "switching", OLD).await?;
    let x = on(OLD, b"switch x");
    let y = on(OLD, b"switch y");
    record(store, &x).await?;
    record(store, &y).await?;
    commit_files(store, repo_id, owner, "switching-1", &[&x, &y]).await?;
    let wrong_from = store
        .switch_backend(repo_id, NEW, OLD)
        .await
        .map_err(ctx("switch from the wrong backend"))?;
    check(
        wrong_from == BackendSwitch::NotBound,
        "a switch from the wrong backend is refused",
    )?;
    let unknown = store
        .switch_backend(EntityId::generate(IdKind::Repo), OLD, NEW)
        .await
        .map_err(ctx("switch unknown repository"))?;
    check(
        unknown == BackendSwitch::NotBound,
        "a switch of an unknown repository is refused",
    )?;
    let both_missing = store
        .switch_backend(repo_id, OLD, NEW)
        .await
        .map_err(ctx("switch with two missing"))?;
    check(
        both_missing == BackendSwitch::Missing(2),
        "a switch is refused with the number of files missing",
    )?;
    switch_once_files_arrive(store, repo_id).await?;
    commit_on_new_backend(store, repo_id, owner).await
}

/// The count of missing files goes down as they arrive, and the last one allows the switch.
async fn switch_once_files_arrive<S: MetadataStore>(
    store: &S,
    repo_id: EntityId,
) -> Result<(), String> {
    record(store, &on(NEW, b"switch x")).await?;
    let one_missing = store
        .switch_backend(repo_id, OLD, NEW)
        .await
        .map_err(ctx("switch with one missing"))?;
    check(
        one_missing == BackendSwitch::Missing(1),
        "the count goes down as files arrive",
    )?;
    record(store, &on(NEW, b"switch y")).await?;
    let switched = store
        .switch_backend(repo_id, OLD, NEW)
        .await
        .map_err(ctx("switch"))?;
    check(
        switched == BackendSwitch::Switched,
        "a switch is done when every file is there",
    )?;
    let again = store
        .switch_backend(repo_id, OLD, NEW)
        .await
        .map_err(ctx("switch again"))?;
    check(
        again == BackendSwitch::NotBound,
        "a switched repository is no longer bound to the old backend",
    )
}

/// A commit on the new backend succeeds; one that lists a file only on the old backend is refused.
async fn commit_on_new_backend<S: MetadataStore>(
    store: &S,
    repo_id: EntityId,
    owner: EntityId,
) -> Result<(), String> {
    let old_only = on(OLD, b"switch old only");
    record(store, &old_only).await?;
    let stale = store
        .commit_revision(request(
            repo_id,
            MAIN,
            head(store, repo_id, MAIN).await?,
            "switching-late",
            owner,
            vec![listed("late.bin", &old_only)],
        ))
        .await;
    check(
        matches!(stale, Err(MetaError::Invalid(_))),
        "a commit is refused for a file that is only on the old backend",
    )?;
    let fresh = on(NEW, b"switch w");
    record(store, &fresh).await?;
    let revision = commit_files(store, repo_id, owner, "switching-2", &[&fresh]).await?;
    let moved = head(store, repo_id, MAIN).await?;
    check(
        moved == Some(revision),
        "a commit on the new backend succeeds after the switch",
    )
}

async fn purged_files_do_not_block<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let repo_id = repo(store, "purged-switch", OLD).await?;
    let blob = on(OLD, b"purged before switch");
    record(store, &blob).await?;
    commit_files(store, repo_id, owner, "purged-1", &[&blob]).await?;
    store
        .purge_blob(blob.blake3, "withdrawn", STARTED, true)
        .await
        .map_err(ctx("purge before switch"))?;
    let switched = store
        .switch_backend(repo_id, OLD, NEW)
        .await
        .map_err(ctx("switch after purge"))?;
    check(
        switched == BackendSwitch::Switched,
        "purged files do not block a switch",
    )
}

/// The open upload of the moved repository is aborted; the open upload of another one is not.
async fn switch_aborts_only_this_repositorys_uploads<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let moving = repo(store, "uploading", OLD).await?;
    let other = repo(store, "uploading-other", OLD).await?;
    let mine = upload(moving, owner, b"upload of the moved repository");
    let mine_id = mine.id;
    store
        .create_upload(mine)
        .await
        .map_err(ctx("open upload of the moved repository"))?;
    let theirs = upload(other, owner, b"upload of another repository");
    let theirs_id = theirs.id;
    store
        .create_upload(theirs)
        .await
        .map_err(ctx("open upload of another repository"))?;
    let switched = store
        .switch_backend(moving, OLD, NEW)
        .await
        .map_err(ctx("switch with uploads"))?;
    check(
        switched == BackendSwitch::Switched,
        "the repository switches",
    )?;
    let mine_now = state_of(store, mine_id).await?;
    check(
        mine_now == Some(UploadState::Aborted),
        "a switch aborts the open uploads of the repository",
    )?;
    let theirs_now = state_of(store, theirs_id).await?;
    check(
        theirs_now == Some(UploadState::Open),
        "a switch leaves the uploads of other repositories open",
    )
}

/// The state of an upload session, if it exists.
async fn state_of<S: MetadataStore>(
    store: &S,
    id: EntityId,
) -> Result<Option<UploadState>, String> {
    let found: Option<Upload> = store.get_upload(id).await.map_err(ctx("get upload"))?;
    Ok(found.map(|upload| upload.state))
}
