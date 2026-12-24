// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for garbage collection: reachability, marks, pruning and the claim of
//! blobs. Called from `run_conformance`, through the store trait only. The prune and mark calls
//! act on the whole store, so this module runs last.

use kipu_core::{Digest, EntityId, IdKind, Visibility};

use crate::conformance::{
    blob_record, check, commit, ctx, head, new_account, request, CREATED_AT, FAR_FUTURE, MAIN,
};
use crate::{BlobMark, BlobRecord, EntryRow, MetadataStore, NewRepo, NewUpload, Repo, RepoState};

/// The first mark of a run; the cutoffs below are placed around it.
const MARKED_1: &str = "2026-12-20T10:00:00Z";
const MARKED_2: &str = "2026-12-21T10:00:00Z";
const MARKED_3: &str = "2026-12-22T10:00:00Z";
/// Before every mark, so nothing is due.
const BEFORE_1: &str = "2026-12-19T00:00:00Z";
/// Lapsed before `MARKED_1`.
const EXPIRED: &str = "2026-12-19T12:00:00Z";
const LOCAL: &str = "local";
const ARCHIVE: &str = "archive";
const TAG: &str = "refs/tags/keep";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = store
        .create_account(new_account("gc"))
        .await
        .map_err(ctx("gc account"))?
        .id;
    commits_stay_reachable(store, owner).await?;
    deleted_branch_marks_every_commit(store, owner).await?;
    tag_keeps_the_tagged_commit_and_its_ancestors(store, owner).await?;
    first_mark_time_is_kept(store, owner).await?;
    reachable_again_loses_its_mark(store, owner).await?;
    shared_blob_is_kept_while_one_repository_uses_it(store, owner).await?;
    blob_on_two_backends_is_marked_per_backend(store, owner).await?;
    soft_deleted_repository_still_uses_its_blobs(store, owner).await?;
    open_session_protects_its_blob(store, owner).await?;
    claims_and_marks(store, owner).await
}

/// The cases about giving up single blobs and about the marks they wait with.
async fn claims_and_marks<S: MetadataStore>(store: &S, owner: EntityId) -> Result<(), String> {
    claim_refuses_a_blob_used_again(store, owner).await?;
    claim_refuses_a_blob_without_an_old_mark(store).await?;
    claim_refuses_a_blob_listed_by_an_unpruned_revision(store, owner).await?;
    untracked_digests_are_marked_and_recording_clears_the_mark(store).await?;
    a_mark_goes_when_the_bytes_are_gone(store).await
}

/// A blob record for `data` located on `backend`.
fn on(backend: &str, data: &[u8]) -> BlobRecord {
    BlobRecord {
        backend: backend.to_owned(),
        ..blob_record(data)
    }
}

/// The entry that lists a stored blob as `weights.bin`.
fn entry(record: &BlobRecord) -> EntryRow {
    EntryRow {
        path: "weights.bin".to_owned(),
        blake3: record.blake3,
        size: record.size,
        mode: "file".to_owned(),
    }
}

/// An upload session for `data` in `repo`, lapsing at `expires_at`.
fn upload(repo: EntityId, owner: EntityId, data: &[u8], expires_at: &str) -> NewUpload {
    NewUpload {
        id: EntityId::generate(IdKind::Upload),
        repo_id: repo,
        account_id: owner,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
        size: data.len() as u64,
        backend: LOCAL.to_owned(),
        expires_at: expires_at.to_owned(),
    }
}

/// Record a blob on its backend.
async fn record_blob<S: MetadataStore>(store: &S, record: BlobRecord) -> Result<(), String> {
    store
        .put_blob_record(record)
        .await
        .map_err(ctx("record blob"))
}

/// A private repository of the `gc` namespace on `backend`.
async fn create_repo_on<S: MetadataStore>(
    store: &S,
    name: &str,
    backend: &str,
) -> Result<Repo, String> {
    let new = NewRepo {
        namespace: "gc".to_owned(),
        name: name.to_owned(),
        visibility: Visibility::Private,
        storage_backend: backend.to_owned(),
    };
    store.create_repo(new).await.map_err(ctx("create repo"))
}

/// Commit one revision on the main branch of `repo` that lists `record`. Returns its digest.
async fn commit_blob<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    owner: EntityId,
    label: &str,
    expected: Option<Digest>,
    record: &BlobRecord,
) -> Result<Digest, String> {
    let req = request(repo, MAIN, expected, label, owner, vec![entry(record)]);
    let revision = req.revision_id;
    commit(store, req).await?;
    Ok(revision)
}

/// Three commits in a row on the main branch of `repo`, oldest first. Each lists its own blob.
async fn chain<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    owner: EntityId,
    tag: &str,
) -> Result<Vec<Digest>, String> {
    let mut revisions: Vec<Digest> = Vec::new();
    for n in 1..=3 {
        let record = on(LOCAL, format!("{tag} weights {n}").as_bytes());
        record_blob(store, record.clone()).await?;
        let expected = revisions.last().copied();
        let label = format!("{tag}-{n}");
        let revision = commit_blob(store, repo, owner, &label, expected, &record).await?;
        revisions.push(revision);
    }
    Ok(revisions)
}

/// A repository with a three-commit branch.
async fn repo_with_chain<S: MetadataStore>(
    store: &S,
    owner: EntityId,
    name: &str,
) -> Result<(Repo, Vec<Digest>), String> {
    let repo = create_repo_on(store, name, LOCAL).await?;
    let revisions = chain(store, repo.id, owner, name).await?;
    Ok((repo, revisions))
}

/// How many of the revisions are still stored in `repo`.
async fn count_kept<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    revisions: &[Digest],
) -> Result<usize, String> {
    let mut kept = 0;
    for revision in revisions {
        let found = store
            .get_revision(repo, *revision)
            .await
            .map_err(ctx("get revision"))?;
        kept += usize::from(found.is_some());
    }
    Ok(kept)
}

/// Mark the unreachable revisions of every repository at `at`.
async fn mark_revs<S: MetadataStore>(store: &S, at: &str) -> Result<(), String> {
    store
        .mark_revisions(at)
        .await
        .map_err(ctx("mark revisions"))
}

/// Prune the revisions marked at or before `cutoff`.
async fn prune_revs<S: MetadataStore>(store: &S, cutoff: &str) -> Result<(), String> {
    store
        .prune_revisions(cutoff)
        .await
        .map(|_| ())
        .map_err(ctx("prune revisions"))
}

/// Remove a reference that must exist.
async fn delete_ref_checked<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    name: &str,
) -> Result<(), String> {
    let deleted = store
        .delete_ref(repo, name)
        .await
        .map_err(ctx("delete ref"))?;
    check(deleted, "the reference existed and was deleted")
}

/// Mark unused blobs on `backend` at `at`; `untracked` are digests without a location.
async fn mark_blobs_on<S: MetadataStore>(
    store: &S,
    backend: &str,
    untracked: &[Digest],
    at: &str,
) -> Result<(), String> {
    store
        .mark_blobs(backend, untracked, at)
        .await
        .map_err(ctx("mark blobs"))
}

/// The mark of a blob on `backend`, if it has one.
async fn mark_of<S: MetadataStore>(
    store: &S,
    backend: &str,
    digest: Digest,
) -> Result<Option<BlobMark>, String> {
    let marks = store.blob_marks(backend).await.map_err(ctx("blob marks"))?;
    Ok(marks.into_iter().find(|mark| mark.blake3 == digest))
}

/// Whether the blob is located on `backend`.
async fn located<S: MetadataStore>(
    store: &S,
    backend: &str,
    digest: Digest,
) -> Result<bool, String> {
    let found = store
        .blob_on(digest, backend)
        .await
        .map_err(ctx("blob on"))?;
    Ok(found.is_some())
}

/// Ask the store to give up one blob.
async fn claim<S: MetadataStore>(
    store: &S,
    backend: &str,
    digest: Digest,
    cutoff: &str,
    now: &str,
) -> Result<bool, String> {
    store
        .claim_blob(backend, digest, cutoff, now)
        .await
        .map_err(ctx("claim blob"))
}

async fn commits_stay_reachable<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let (repo, revisions) = repo_with_chain(store, owner, "chain").await?;
    mark_revs(store, MARKED_1).await?;
    prune_revs(store, FAR_FUTURE).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 3,
        "a chain of three commits stays while its branch points at it",
    )?;
    check(
        head(store, repo.id, MAIN).await? == revisions.last().copied(),
        "the branch still points at the newest commit",
    )
}

async fn deleted_branch_marks_every_commit<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let (repo, revisions) = repo_with_chain(store, owner, "branch").await?;
    delete_ref_checked(store, repo.id, MAIN).await?;
    mark_revs(store, MARKED_1).await?;
    prune_revs(store, BEFORE_1).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 3,
        "a mark is not due before its time",
    )?;
    prune_revs(store, MARKED_2).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 0,
        "a deleted branch marks all of its commits, which are pruned once due",
    )
}

async fn tag_keeps_the_tagged_commit_and_its_ancestors<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let (repo, revisions) = repo_with_chain(store, owner, "tagged").await?;
    let tagged = store
        .create_tag(repo.id, "refs/tags/v1", revisions[1], owner, CREATED_AT)
        .await
        .map_err(ctx("tag middle"))?;
    check(tagged, "a tag can be created on a middle commit")?;
    delete_ref_checked(store, repo.id, MAIN).await?;
    mark_revs(store, MARKED_1).await?;
    prune_revs(store, FAR_FUTURE).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 2,
        "a tag keeps its commit and the ancestors, and the commit after it is pruned",
    )
}

async fn first_mark_time_is_kept<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let (repo, revisions) = repo_with_chain(store, owner, "first-mark").await?;
    delete_ref_checked(store, repo.id, MAIN).await?;
    mark_revs(store, MARKED_1).await?;
    mark_revs(store, MARKED_2).await?;
    prune_revs(store, MARKED_1).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 0,
        "a later run keeps the first mark time",
    )
}

async fn reachable_again_loses_its_mark<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let (repo, revisions) = repo_with_chain(store, owner, "revived").await?;
    delete_ref_checked(store, repo.id, MAIN).await?;
    mark_revs(store, MARKED_1).await?;
    let revived = store
        .create_tag(repo.id, TAG, revisions[2], owner, CREATED_AT)
        .await
        .map_err(ctx("revive by tag"))?;
    check(revived, "a tag revives the branch's commits")?;
    prune_revs(store, FAR_FUTURE).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 3,
        "a commit that became reachable after marking is not pruned",
    )?;
    mark_revs(store, MARKED_2).await?;
    delete_ref_checked(store, repo.id, TAG).await?;
    mark_revs(store, MARKED_3).await?;
    prune_revs(store, MARKED_2).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 3,
        "a revision that was reachable again lost its mark",
    )?;
    prune_revs(store, MARKED_3).await?;
    check(
        count_kept(store, repo.id, &revisions).await? == 0,
        "a revision marked again after its revival is pruned when due",
    )
}

async fn shared_blob_is_kept_while_one_repository_uses_it<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let record = on(LOCAL, b"shared by two repositories");
    record_blob(store, record.clone()).await?;
    let first = create_repo_on(store, "shared-a", LOCAL).await?;
    let second = create_repo_on(store, "shared-b", LOCAL).await?;
    commit_blob(store, first.id, owner, "shared-a", None, &record).await?;
    commit_blob(store, second.id, owner, "shared-b", None, &record).await?;
    delete_ref_checked(store, first.id, MAIN).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_1).await?;
    check(
        mark_of(store, LOCAL, record.blake3).await?.is_none(),
        "a blob that another repository's branch reaches is not marked",
    )?;
    delete_ref_checked(store, second.id, MAIN).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_2).await?;
    check(
        mark_of(store, LOCAL, record.blake3).await?.is_some(),
        "a blob that no branch reaches is marked",
    )
}

async fn blob_on_two_backends_is_marked_per_backend<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let data = b"on two backends";
    let digest = Digest::blake3_of(data);
    record_blob(store, on(LOCAL, data)).await?;
    let archived = on(ARCHIVE, data);
    record_blob(store, archived.clone()).await?;
    let repo = create_repo_on(store, "archive-only", ARCHIVE).await?;
    commit_blob(store, repo.id, owner, "archive-only", None, &archived).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_1).await?;
    mark_blobs_on(store, ARCHIVE, &[], MARKED_1).await?;
    check(
        mark_of(store, LOCAL, digest).await?.is_some(),
        "a blob unused on its local backend is marked there",
    )?;
    check(
        mark_of(store, ARCHIVE, digest).await?.is_none(),
        "a blob used on its archive backend is not marked there",
    )?;
    check(
        claim(store, LOCAL, digest, MARKED_1, MARKED_2).await?,
        "a blob unused on one backend is claimed there",
    )?;
    check(
        !located(store, LOCAL, digest).await? && located(store, ARCHIVE, digest).await?,
        "claiming on one backend leaves the location on the other",
    )
}

async fn soft_deleted_repository_still_uses_its_blobs<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let record = on(LOCAL, b"soft deleted repository");
    record_blob(store, record.clone()).await?;
    let repo = create_repo_on(store, "soft-deleted", LOCAL).await?;
    commit_blob(store, repo.id, owner, "soft-deleted", None, &record).await?;
    let moved = store
        .transition_repo(
            repo.id,
            RepoState::Active,
            RepoState::SoftDeleted,
            Some(MARKED_1),
        )
        .await
        .map_err(ctx("soft delete"))?;
    check(moved, "the repository was soft-deleted")?;
    mark_blobs_on(store, LOCAL, &[], MARKED_2).await?;
    check(
        mark_of(store, LOCAL, record.blake3).await?.is_none(),
        "a soft-deleted repository's branches still use their blobs",
    )
}

async fn open_session_protects_its_blob<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let repo = create_repo_on(store, "uploads", LOCAL).await?;
    let open_data = b"open upload";
    let expired_data = b"expired upload";
    store
        .create_upload(upload(repo.id, owner, open_data, FAR_FUTURE))
        .await
        .map_err(ctx("open session"))?;
    store
        .create_upload(upload(repo.id, owner, expired_data, EXPIRED))
        .await
        .map_err(ctx("expired session"))?;
    let open = Digest::blake3_of(open_data);
    let expired = Digest::blake3_of(expired_data);
    mark_blobs_on(store, LOCAL, &[open, expired], MARKED_1).await?;
    check(
        mark_of(store, LOCAL, open).await?.is_none(),
        "an open session protects the blob it will bring",
    )?;
    check(
        mark_of(store, LOCAL, expired).await?.is_some(),
        "an expired session does not protect its blob",
    )
}

async fn claim_refuses_a_blob_used_again<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let record = on(LOCAL, b"used again");
    record_blob(store, record.clone()).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_1).await?;
    let repo = create_repo_on(store, "reuse", LOCAL).await?;
    commit_blob(store, repo.id, owner, "reuse", None, &record).await?;
    check(
        !claim(store, LOCAL, record.blake3, MARKED_1, MARKED_2).await?,
        "a claim refuses a blob that a revision lists again",
    )?;
    check(
        located(store, LOCAL, record.blake3).await?,
        "a refused claim keeps the location",
    )
}

async fn claim_refuses_a_blob_without_an_old_mark<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let late = on(LOCAL, b"marked too late");
    record_blob(store, late.clone()).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_2).await?;
    check(
        !claim(store, LOCAL, late.blake3, MARKED_1, MARKED_3).await?,
        "a claim refuses a mark that is newer than the cutoff",
    )?;
    let unmarked = on(LOCAL, b"never marked");
    record_blob(store, unmarked.clone()).await?;
    check(
        !claim(store, LOCAL, unmarked.blake3, FAR_FUTURE, MARKED_3).await?,
        "a claim refuses a blob that has no mark",
    )
}

async fn claim_refuses_a_blob_listed_by_an_unpruned_revision<S: MetadataStore>(
    store: &S,
    owner: EntityId,
) -> Result<(), String> {
    let record = on(LOCAL, b"listed by a dropped commit");
    let digest = record.blake3;
    record_blob(store, record.clone()).await?;
    let repo = create_repo_on(store, "dropped", LOCAL).await?;
    let first = commit_blob(store, repo.id, owner, "dropped-1", None, &record).await?;
    delete_ref_checked(store, repo.id, MAIN).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_1).await?;
    check(
        !claim(store, LOCAL, digest, FAR_FUTURE, MARKED_2).await?,
        "a claim refuses a blob that an unpruned revision still lists",
    )?;
    mark_revs(store, MARKED_1).await?;
    prune_revs(store, FAR_FUTURE).await?;
    check(
        claim(store, LOCAL, digest, FAR_FUTURE, MARKED_2).await?,
        "a claim takes a blob once no revision lists it",
    )?;
    check(
        !located(store, LOCAL, digest).await?,
        "a claimed blob is not found on its backend",
    )?;
    record_blob(store, record.clone()).await?;
    let again = commit_blob(store, repo.id, owner, "dropped-1", None, &record).await?;
    check(
        again == first && head(store, repo.id, MAIN).await? == Some(first),
        "a claimed blob can be recorded and committed again",
    )
}

async fn untracked_digests_are_marked_and_recording_clears_the_mark<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let ghost = Digest::blake3_of(b"untracked bytes");
    mark_blobs_on(store, LOCAL, &[ghost], MARKED_1).await?;
    check(
        mark_of(store, LOCAL, ghost)
            .await?
            .is_some_and(|m| m.size.is_none() && m.since == MARKED_1),
        "an untracked digest is marked with no known size",
    )?;
    mark_blobs_on(store, LOCAL, &[ghost], MARKED_2).await?;
    check(
        mark_of(store, LOCAL, ghost)
            .await?
            .is_some_and(|m| m.since == MARKED_1),
        "a later run keeps the first mark of an untracked digest",
    )?;
    record_blob(store, on(LOCAL, b"untracked bytes")).await?;
    check(
        mark_of(store, LOCAL, ghost).await?.is_none(),
        "recording a blob on a backend clears its mark there",
    )?;
    let gone = Digest::blake3_of(b"untracked and claimed");
    mark_blobs_on(store, LOCAL, &[gone], MARKED_1).await?;
    check(
        claim(store, LOCAL, gone, MARKED_1, MARKED_2).await?
            && mark_of(store, LOCAL, gone).await?.is_none(),
        "an untracked digest is claimed and loses its mark",
    )
}

async fn a_mark_goes_when_the_bytes_are_gone<S: MetadataStore>(store: &S) -> Result<(), String> {
    let gone = Digest::blake3_of(b"removed by hand");
    mark_blobs_on(store, LOCAL, &[gone], MARKED_1).await?;
    mark_blobs_on(store, LOCAL, &[], MARKED_2).await?;
    check(
        mark_of(store, LOCAL, gone).await?.is_none(),
        "bytes that are neither recorded nor listed keep no mark",
    )
}
