// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for repository listing, blob and revision reads, references and upload
//! sessions. Called from `run_conformance`.

use kipu_core::{Digest, EntityId, IdKind};

use crate::conformance::{
    check, commit, ctx, new_account, new_repo, request, stage, CREATED_AT, FAR_FUTURE, MAIN,
};
use crate::{MetadataStore, NewUpload, UploadState};

const NOW: &str = "2026-12-16T10:00:00Z";
const LAPSED: &str = "2026-12-16T09:00:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    repos_list_in_order_after_a_cursor(store).await?;
    blobs_are_read_back(store).await?;
    revisions_entries_and_refs_are_read_back(store).await?;
    uploads_follow_their_lifecycle(store).await
}

async fn repos_list_in_order_after_a_cursor<S: MetadataStore>(store: &S) -> Result<(), String> {
    store
        .create_account(new_account("lister"))
        .await
        .map_err(ctx("lister"))?;
    let first = store
        .create_repo(new_repo("lister", "b-model"))
        .await
        .map_err(ctx("list repo"))?;
    for name in ["a-model", "c-model"] {
        store
            .create_repo(new_repo("lister", name))
            .await
            .map_err(ctx("list repo"))?;
    }
    let by_id = store
        .get_repo_by_id(first.id)
        .await
        .map_err(ctx("get repo by id"))?;
    check(by_id == Some(first), "a repository reads back by id")?;
    let all = store.list_repos(None, 500).await.map_err(ctx("list"))?;
    let mine: Vec<&str> = all
        .iter()
        .filter(|r| r.namespace == "lister")
        .map(|r| r.name.as_str())
        .collect();
    check(
        mine == ["a-model", "b-model", "c-model"],
        "repositories list by namespace then name",
    )?;
    let page = store
        .list_repos(Some(("lister", "a-model")), 1)
        .await
        .map_err(ctx("page"))?;
    check(
        page.len() == 1 && page[0].name == "b-model",
        "a cursor returns the next repository only",
    )
}

async fn blobs_are_read_back<S: MetadataStore>(store: &S) -> Result<(), String> {
    let entry = stage(store, "weights.bin", b"blob-read-back").await?;
    let found = store
        .get_blob(entry.blake3)
        .await
        .map_err(ctx("get blob"))?
        .ok_or("a staged blob is readable")?;
    check(found.size == entry.size, "a blob reads back its size")?;
    check(found.backend == "local", "a blob reads back its backend")?;
    check(
        found.sha256 == Some(Digest::sha256_of(b"blob-read-back")),
        "a blob reads back its SHA-256",
    )?;
    let absent = store
        .get_blob(Digest::blake3_of(b"never stored"))
        .await
        .map_err(ctx("get absent blob"))?;
    check(absent.is_none(), "an unknown blob reads as None")
}

async fn revisions_entries_and_refs_are_read_back<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let author = store
        .create_account(new_account("reader"))
        .await
        .map_err(ctx("reader"))?;
    let repo = store
        .create_repo(new_repo("reader", "read-repo"))
        .await
        .map_err(ctx("read repo"))?;
    let entries = vec![
        stage(store, "z.txt", b"zed").await?,
        stage(store, "a.txt", b"ay").await?,
    ];
    let req = request(repo.id, MAIN, None, "read back", author.id, entries);
    let id = req.revision_id;
    let bytes = req.manifest_bytes.clone();
    commit(store, req).await?;
    let revision = store
        .get_revision(repo.id, id)
        .await
        .map_err(ctx("get revision"))?
        .ok_or("a committed revision is readable")?;
    check(
        revision.manifest_bytes == bytes,
        "manifest bytes are verbatim",
    )?;
    check(revision.author == author.id, "the author is stored")?;
    check(revision.created_at == CREATED_AT, "the time is stored")?;
    let listed = store
        .list_entries(repo.id, id)
        .await
        .map_err(ctx("list entries"))?;
    let paths: Vec<&str> = listed.iter().map(|e| e.path.as_str()).collect();
    check(paths == ["a.txt", "z.txt"], "entries are ordered by path")?;
    let totals = store
        .revision_totals(repo.id, id)
        .await
        .map_err(ctx("totals"))?;
    check(totals == (2, 5), "totals sum the files of a revision")?;
    let count = store.count_revisions(repo.id).await.map_err(ctx("count"))?;
    check(count == 1, "revisions are counted per repository")?;
    let refs = store.list_refs(repo.id).await.map_err(ctx("list refs"))?;
    check(
        refs.len() == 1 && refs[0].name == MAIN && refs[0].revision == id,
        "refs list the committed head",
    )?;
    let other = store
        .get_revision(repo.id, Digest::blake3_of(b"other"))
        .await
        .map_err(ctx("get absent revision"))?;
    check(other.is_none(), "an unknown revision reads as None")
}

fn new_upload(repo: EntityId, account: EntityId, data: &[u8], expires_at: &str) -> NewUpload {
    NewUpload {
        id: EntityId::generate(IdKind::Upload),
        repo_id: repo,
        account_id: account,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
        size: data.len() as u64,
        backend: "local".to_owned(),
        expires_at: expires_at.to_owned(),
    }
}

async fn uploads_follow_their_lifecycle<S: MetadataStore>(store: &S) -> Result<(), String> {
    let account = store
        .create_account(new_account("uploader"))
        .await
        .map_err(ctx("uploader"))?;
    let repo = store
        .create_repo(new_repo("uploader", "upload-repo"))
        .await
        .map_err(ctx("upload repo"))?;
    let open = new_upload(repo.id, account.id, b"one", FAR_FUTURE);
    store
        .create_upload(open.clone())
        .await
        .map_err(ctx("create upload"))?;
    let stored = store
        .get_upload(open.id)
        .await
        .map_err(ctx("get upload"))?
        .ok_or("an opened session is readable")?;
    check(
        stored.spec == open && stored.state == UploadState::Open,
        "a session reads back as opened",
    )?;
    let found = store
        .find_open_upload(repo.id, account.id, open.blake3, NOW)
        .await
        .map_err(ctx("find upload"))?;
    check(found.is_some(), "an open session is found for its blob")?;
    finish_and_expire(store, repo.id, account.id, &open).await
}

async fn finish_and_expire<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    account: EntityId,
    open: &NewUpload,
) -> Result<(), String> {
    let done = store
        .set_upload_state(open.id, UploadState::Completed)
        .await
        .map_err(ctx("complete upload"))?;
    check(done, "an open session completes")?;
    let again = store
        .set_upload_state(open.id, UploadState::Aborted)
        .await
        .map_err(ctx("abort completed upload"))?;
    check(!again, "a completed session cannot change state")?;
    let gone = store
        .find_open_upload(repo, account, open.blake3, NOW)
        .await
        .map_err(ctx("find completed"))?;
    check(gone.is_none(), "a completed session is no longer found")?;
    let stale = new_upload(repo, account, b"two", LAPSED);
    store
        .create_upload(stale.clone())
        .await
        .map_err(ctx("create stale"))?;
    let hidden = store
        .find_open_upload(repo, account, stale.blake3, NOW)
        .await
        .map_err(ctx("find stale"))?;
    check(hidden.is_none(), "a lapsed session is not found")?;
    let expired = store.expire_uploads(NOW).await.map_err(ctx("expire"))?;
    check(expired == [stale.id], "expiry aborts only lapsed sessions")?;
    let aborted = store.get_upload(stale.id).await.map_err(ctx("get stale"))?;
    check(
        aborted.is_some_and(|u| u.state == UploadState::Aborted),
        "an expired session is aborted",
    )
}
