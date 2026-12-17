// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for tags, visibility, soft and hard deletion, and purging. Called from
//! `run_conformance`.

use kipu_core::{Digest, EntityId, Visibility};

use crate::conformance::{check, commit, ctx, new_account, new_repo, request, stage, MAIN};
use crate::{MetadataStore, Repo, RepoState};

const AT: &str = "2026-12-16T11:00:00Z";
const TAG: &str = "refs/tags/v1";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let (repo, account, head) = fixture(store).await?;
    tags_are_created_once_and_deleted(store, &repo, account, head).await?;
    visibility_changes(store, &repo).await?;
    purging_marks_blobs_and_leaves_a_tombstone(store, &repo, head).await?;
    soft_deletion_hides_restores_and_removes(store, &repo).await
}

/// An account, a repository with one commit holding two files, and that commit's id.
async fn fixture<S: MetadataStore>(store: &S) -> Result<(Repo, EntityId, Digest), String> {
    let account = store
        .create_account(new_account("lifecycle"))
        .await
        .map_err(ctx("lifecycle account"))?;
    let repo = store
        .create_repo(new_repo("lifecycle", "model"))
        .await
        .map_err(ctx("lifecycle repo"))?;
    let entries = vec![
        stage(store, "weights.bin", b"lifecycle weights").await?,
        stage(store, "README.md", b"lifecycle card").await?,
    ];
    let req = request(repo.id, MAIN, None, "first", account.id, entries);
    let head = req.revision_id;
    commit(store, req).await?;
    Ok((repo, account.id, head))
}

async fn tags_are_created_once_and_deleted<S: MetadataStore>(
    store: &S,
    repo: &Repo,
    by: EntityId,
    head: Digest,
) -> Result<(), String> {
    let made = store
        .create_tag(repo.id, TAG, head, by, AT)
        .await
        .map_err(ctx("create tag"))?;
    check(made, "a new tag is created")?;
    let again = store
        .create_tag(repo.id, TAG, head, by, AT)
        .await
        .map_err(ctx("create tag again"))?;
    check(!again, "an existing tag name is not created again")?;
    let found = store.get_ref(repo.id, TAG).await.map_err(ctx("get tag"))?;
    check(found == Some(head), "the tag points at its revision")?;
    let unknown = Digest::blake3_of(b"no such revision");
    let missing = store
        .create_tag(repo.id, "refs/tags/v2", unknown, by, AT)
        .await;
    check(
        missing.is_err(),
        "a tag cannot point at an unknown revision",
    )?;
    let removed = store
        .delete_ref(repo.id, TAG)
        .await
        .map_err(ctx("delete tag"))?;
    check(removed, "an existing tag is deleted")?;
    let gone = store
        .delete_ref(repo.id, TAG)
        .await
        .map_err(ctx("delete again"))?;
    check(!gone, "deleting a missing reference reports false")?;
    let still = store
        .get_ref(repo.id, MAIN)
        .await
        .map_err(ctx("get main"))?;
    check(still == Some(head), "other references are untouched")
}

async fn visibility_changes<S: MetadataStore>(store: &S, repo: &Repo) -> Result<(), String> {
    let changed = store
        .set_visibility(repo.id, Visibility::ViewOnly)
        .await
        .map_err(ctx("set visibility"))?;
    check(changed, "visibility is changed")?;
    let reread = store.get_repo_by_id(repo.id).await.map_err(ctx("reread"))?;
    check(
        reread.is_some_and(|r| r.visibility == Visibility::ViewOnly),
        "the new visibility reads back",
    )?;
    let unknown = EntityId::generate(kipu_core::IdKind::Repo);
    let none = store
        .set_visibility(unknown, Visibility::Public)
        .await
        .map_err(ctx("set visibility of unknown"))?;
    check(!none, "an unknown repository is reported as not changed")
}

async fn purging_marks_blobs_and_leaves_a_tombstone<S: MetadataStore>(
    store: &S,
    repo: &Repo,
    head: Digest,
) -> Result<(), String> {
    let digest = Digest::blake3_of(b"lifecycle weights");
    let sharing = store.blob_repos(digest).await.map_err(ctx("blob repos"))?;
    check(
        sharing == [("lifecycle".to_owned(), "model".to_owned())],
        "the repositories that hold a blob are listed",
    )?;
    let done = store
        .purge_blob(digest, "licence withdrawn", AT, true)
        .await
        .map_err(ctx("purge"))?;
    check(done, "a present blob is purged")?;
    let again = store
        .purge_blob(digest, "again", AT, true)
        .await
        .map_err(ctx("purge again"))?;
    check(!again, "a blob is purged once")?;
    let exists = store.blob_exists(digest).await.map_err(ctx("exists"))?;
    check(!exists, "a purged blob no longer counts as present")?;
    let purged = store
        .purged_digests(repo.id, head)
        .await
        .map_err(ctx("purged digests"))?;
    check(purged == [digest], "a revision reports its purged files")?;
    let record = store.tombstone(digest).await.map_err(ctx("tombstone"))?;
    check(
        record.is_some_and(|t| t.reason == "licence withdrawn" && t.refuse_reupload),
        "the tombstone keeps the reason",
    )?;
    let kept = store.tombstone(Digest::blake3_of(b"lifecycle card")).await;
    check(
        kept.map_err(ctx("tombstone"))?.is_none(),
        "other blobs have none",
    )
}

async fn soft_deletion_hides_restores_and_removes<S: MetadataStore>(
    store: &S,
    repo: &Repo,
) -> Result<(), String> {
    let deleted = store
        .transition_repo(repo.id, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .map_err(ctx("soft delete"))?;
    check(deleted, "an active repository is soft-deleted")?;
    let twice = store
        .transition_repo(repo.id, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .map_err(ctx("soft delete again"))?;
    check(!twice, "a deleted repository is not deleted again")?;
    let listed = store.list_repos(None, 500).await.map_err(ctx("list"))?;
    check(
        listed.iter().all(|r| r.id != repo.id),
        "a soft-deleted repository is not listed",
    )?;
    let in_state = store
        .list_repos_in_state(RepoState::SoftDeleted, 50)
        .await
        .map_err(ctx("list deleted"))?;
    check(
        in_state
            .iter()
            .any(|r| r.id == repo.id && r.deleted_at.as_deref() == Some(AT)),
        "the deleted list shows it with its time",
    )?;
    let taken = store.create_repo(new_repo("lifecycle", "model")).await;
    check(taken.is_err(), "a soft-deleted name stays reserved")?;
    let restored = store
        .transition_repo(repo.id, RepoState::SoftDeleted, RepoState::Active, None)
        .await
        .map_err(ctx("restore"))?;
    check(restored, "a soft-deleted repository is restored")?;
    let refused = store
        .delete_repo_rows(repo.id)
        .await
        .map_err(ctx("delete active"))?;
    check(!refused, "an active repository is never hard-deleted")?;
    hard_deletion_removes_everything(store, repo).await
}

async fn hard_deletion_removes_everything<S: MetadataStore>(
    store: &S,
    repo: &Repo,
) -> Result<(), String> {
    store
        .transition_repo(repo.id, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .map_err(ctx("soft delete"))?;
    let removed = store
        .delete_repo_rows(repo.id)
        .await
        .map_err(ctx("hard delete"))?;
    check(removed, "a soft-deleted repository is hard-deleted")?;
    let gone = store.get_repo_by_id(repo.id).await.map_err(ctx("reread"))?;
    check(gone.is_none(), "its row is gone")?;
    let refs = store.list_refs(repo.id).await.map_err(ctx("refs"))?;
    check(refs.is_empty(), "its references are gone")?;
    let again = store.create_repo(new_repo("lifecycle", "model")).await;
    check(again.is_ok(), "the name is free after a hard delete")
}
