// SPDX-License-Identifier: Apache-2.0
//! Conformance suite that every `MetadataStore` implementation must pass.
//!
//! The suite is reusable: another store runs the same checks against an empty database.

use std::fmt::{Debug, Display};
use std::sync::Arc;

use kipu_core::timestamp::is_canonical;
use kipu_core::{Digest, EntityId, IdKind, Visibility};

use crate::{
    AuditEvent, BlobRecord, CommitRequest, EntryRow, MetaError, MetadataStore, NewAccount, NewRepo,
    NewSession, NewToken, RepoState, Token, SETUP_COMPLETE_KEY,
};

pub(crate) const MAIN: &str = "refs/heads/main";
const RACE: &str = "refs/heads/race";
const RACERS: usize = 16;
pub(crate) const CREATED_AT: &str = "2026-12-15T10:11:00Z";
/// A lookup time that every fixture below is still live at.
const LOOKUP_NOW: &str = "2026-12-16T10:00:00Z";
/// An expiry far enough away that no fixture lapses during the run.
pub(crate) const FAR_FUTURE: &str = "2030-01-01T00:00:00Z";

/// Run every check against `store`, which must start empty.
///
/// Returns a message naming the first check that failed.
pub async fn run_conformance<S: MetadataStore + 'static>(store: Arc<S>) -> Result<(), String> {
    store.migrate().await.map_err(ctx("migrate"))?;
    core_checks(&store).await?;
    account_and_session_checks(store.as_ref()).await?;
    token_checks(store.as_ref()).await?;
    crate::conformance_transfer::run(store.as_ref()).await?;
    crate::conformance_lifecycle::run(store.as_ref()).await?;
    crate::conformance_locations::run(store.as_ref()).await?;
    crate::conformance_admin::run(store.as_ref()).await?;
    crate::conformance_orgs::run(store.as_ref()).await?;
    crate::conformance_teams::run(store.as_ref()).await?;
    run_whole_store_checks(store.as_ref()).await
}

/// The checks of jobs, search, moves, garbage collection and backups, in the order they need: the
/// last ones look at everything that the earlier ones stored.
async fn run_whole_store_checks<S: MetadataStore>(store: &S) -> Result<(), String> {
    crate::conformance_jobs::run(store).await?;
    crate::conformance_search::run(store).await?;
    crate::conformance_signing::run(store).await?;
    crate::conformance_identities::run(store).await?;
    crate::conformance_access::run(store).await?;
    crate::conformance_privacy::run(store).await?;
    crate::conformance_moves::run(store).await?;
    crate::conformance_gc::run(store).await?;
    crate::conformance_backup::run(store).await
}

/// Settings, accounts, repositories, blobs, commits, contention and audit.
async fn core_checks<S: MetadataStore + 'static>(store: &Arc<S>) -> Result<(), String> {
    settings_round_trip(store.as_ref()).await?;
    accounts_are_unique_by_folded_handle(store.as_ref()).await?;
    repos_are_unique_per_namespace(store.as_ref()).await?;
    blobs_are_recorded_once(store.as_ref()).await?;
    commits_move_the_ref(store.as_ref()).await?;
    contention_has_one_winner(Arc::clone(store)).await?;
    audit_is_ordered_newest_first(store.as_ref()).await
}

/// Account fields, profile and password updates, and web sessions.
async fn account_and_session_checks<S: MetadataStore>(store: &S) -> Result<(), String> {
    accounts_round_trip_instance_admin(store).await?;
    profile_updates_are_stored(store).await?;
    password_updates_are_stored(store).await?;
    sessions_live_until_they_expire(store).await?;
    sessions_are_removed_in_bulk(store).await
}

/// API tokens: listing, lookup, touch, revocation and validation.
async fn token_checks<S: MetadataStore>(store: &S) -> Result<(), String> {
    tokens_list_newest_first_and_look_up_live(store).await?;
    tokens_are_touched_and_revoked_by_owner(store).await?;
    token_names_and_hashes_are_checked(store).await
}

async fn settings_round_trip<S: MetadataStore>(store: &S) -> Result<(), String> {
    let done = store
        .is_setup_complete()
        .await
        .map_err(ctx("read setup flag"))?;
    check(!done, "setup is incomplete by default")?;
    let missing = store
        .get_setting("base_url")
        .await
        .map_err(ctx("get setting"))?;
    check(missing.is_none(), "a missing setting reads as None")?;
    store
        .set_setting("base_url", "https://one.test")
        .await
        .map_err(ctx("set setting"))?;
    store
        .set_setting("base_url", "https://two.test")
        .await
        .map_err(ctx("overwrite setting"))?;
    let value = store
        .get_setting("base_url")
        .await
        .map_err(ctx("get setting"))?;
    check(
        value.as_deref() == Some("https://two.test"),
        "a setting is overwritten",
    )?;
    store
        .set_setting(SETUP_COMPLETE_KEY, "true")
        .await
        .map_err(ctx("set setup flag"))?;
    let done = store
        .is_setup_complete()
        .await
        .map_err(ctx("read setup flag"))?;
    check(done, "setup completes when the flag is true")
}

async fn accounts_are_unique_by_folded_handle<S: MetadataStore>(store: &S) -> Result<(), String> {
    let alice = store
        .create_account(new_account("Alice"))
        .await
        .map_err(ctx("create account"))?;
    check(alice.handle == "alice", "the handle is stored case-folded")?;
    check(
        alice.id.kind() == IdKind::Account,
        "account ids carry the acct_ prefix",
    )?;
    let found = store
        .get_account_by_handle("ALICE")
        .await
        .map_err(ctx("lookup account"))?;
    check(
        found.is_some_and(|a| a.id == alice.id),
        "lookup ignores case",
    )?;
    let taken = store.create_account(new_account("alice")).await;
    expect_error(taken, "duplicate handle", is_name_taken)?;
    let taken = store.create_account(new_account("ALICE")).await;
    expect_error(taken, "duplicate handle in other case", is_name_taken)?;
    let empty = store.create_account(new_account("")).await;
    expect_error(empty, "empty handle", is_invalid)?;
    let missing = store
        .get_account_by_handle("nobody")
        .await
        .map_err(ctx("lookup missing"))?;
    check(missing.is_none(), "an unknown handle reads as None")
}

async fn repos_are_unique_per_namespace<S: MetadataStore>(store: &S) -> Result<(), String> {
    store
        .create_account(new_account("owner"))
        .await
        .map_err(ctx("create owner"))?;
    let repo = store
        .create_repo(new_repo("OWNER", "model-a"))
        .await
        .map_err(ctx("create repo"))?;
    let fresh = repo.id.kind() == IdKind::Repo
        && repo.namespace == "owner"
        && repo.default_branch == "main"
        && repo.state == RepoState::Active;
    check(fresh, "a new repository is active on main")?;
    let found = store
        .get_repo("owner", "model-a")
        .await
        .map_err(ctx("lookup repo"))?;
    check(
        found.is_some_and(|r| r.id == repo.id),
        "repository lookup folds the namespace",
    )?;
    let taken = store.create_repo(new_repo("owner", "model-a")).await;
    expect_error(taken, "duplicate repository name", is_name_taken)?;
    let orphan = store.create_repo(new_repo("ghost", "model-b")).await;
    expect_error(orphan, "repository in a missing namespace", is_not_found)?;
    let nameless = store.create_repo(new_repo("owner", "")).await;
    expect_error(nameless, "empty repository name", is_invalid)?;
    let missing = store
        .get_repo("owner", "model-z")
        .await
        .map_err(ctx("lookup missing"))?;
    check(missing.is_none(), "an unknown repository reads as None")
}

async fn blobs_are_recorded_once<S: MetadataStore>(store: &S) -> Result<(), String> {
    let digest = Digest::blake3_of(b"weights");
    let before = store
        .blob_exists(digest)
        .await
        .map_err(ctx("blob_exists"))?;
    check(!before, "an unknown blob is absent")?;
    let record = blob_record(b"weights");
    store
        .put_blob_record(record.clone())
        .await
        .map_err(ctx("put blob"))?;
    store
        .put_blob_record(record)
        .await
        .map_err(ctx("put blob again"))?;
    let after = store
        .blob_exists(digest)
        .await
        .map_err(ctx("blob_exists"))?;
    check(after, "a recorded blob is present")?;
    let swapped = BlobRecord {
        blake3: Digest::sha256_of(b"weights"),
        sha256: None,
        size: 7,
        backend: "local".to_owned(),
    };
    expect_error(
        store.put_blob_record(swapped).await,
        "sha256 digest in the blake3 slot",
        is_invalid,
    )
}

async fn commits_move_the_ref<S: MetadataStore>(store: &S) -> Result<(), String> {
    let author = store
        .create_account(new_account("committer"))
        .await
        .map_err(ctx("author"))?;
    let repo = store
        .create_repo(new_repo("committer", "commit-repo"))
        .await
        .map_err(ctx("repo"))?;
    let readme = stage(store, "README.md", b"hello\n").await?;
    let rev1 = create_then_advance(store, repo.id, author.id, readme.clone()).await?;
    let rev2 = head(store, repo.id, MAIN).await?.ok_or("ref vanished")?;
    commits_refuse_stale_heads(store, repo.id, author.id, rev1, rev2).await?;
    commits_share_revisions_across_refs(store, repo.id, author.id, readme).await?;
    commits_reject_bad_requests(store, repo.id, author.id, rev2).await
}

/// Create `main`, then advance it; returns the first revision.
async fn create_then_advance<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    author: EntityId,
    readme: EntryRow,
) -> Result<Digest, String> {
    let first = request(repo, MAIN, None, "first", author, vec![readme.clone()]);
    let rev1 = first.revision_id;
    check(
        commit(store, first).await?.is_none(),
        "creating a ref returns no previous head",
    )?;
    check(
        head(store, repo, MAIN).await? == Some(rev1),
        "creating a ref sets its target",
    )?;
    let second = request(repo, MAIN, Some(rev1), "second", author, vec![readme]);
    check(
        commit(store, second).await? == Some(rev1),
        "an advance returns the previous head",
    )?;
    check(
        head(store, repo, MAIN).await? != Some(rev1),
        "an advance moves the ref",
    )?;
    Ok(rev1)
}

/// Stale, recreating and absent-ref commits are refused with the actual head.
async fn commits_refuse_stale_heads<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    author: EntityId,
    rev1: Digest,
    rev2: Digest,
) -> Result<(), String> {
    let stale = request(repo, MAIN, Some(rev1), "stale", author, vec![]);
    expect_moved(store.commit_revision(stale).await, Some(rev2))?;
    check(
        head(store, repo, MAIN).await? == Some(rev2),
        "a stale commit leaves the ref alone",
    )?;
    let recreate = request(repo, MAIN, None, "recreate", author, vec![]);
    expect_moved(store.commit_revision(recreate).await, Some(rev2))?;
    let absent = request(repo, "refs/tags/v0", Some(rev1), "absent", author, vec![]);
    expect_moved(store.commit_revision(absent).await, None)
}

/// The same manifest on another reference reuses the revision and creates the new ref.
async fn commits_share_revisions_across_refs<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    author: EntityId,
    readme: EntryRow,
) -> Result<(), String> {
    let tag = request(repo, "refs/tags/v1", None, "first", author, vec![readme]);
    let rev1 = tag.revision_id;
    check(
        commit(store, tag).await?.is_none(),
        "a second reference is created",
    )?;
    check(
        head(store, repo, "refs/tags/v1").await? == Some(rev1),
        "the tag reuses the revision",
    )
}

/// Refuse malformed, forged, dangling and stray commits without moving the ref.
async fn commits_reject_bad_requests<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    author: EntityId,
    current: Digest,
) -> Result<(), String> {
    let bad_name = request(repo, "heads/main", None, "bad-name", author, vec![]);
    expect_error(
        store.commit_revision(bad_name).await,
        "unsupported ref name",
        is_invalid,
    )?;
    let mut forged = request(repo, MAIN, Some(current), "forged", author, vec![]);
    forged.revision_id = Digest::blake3_of(b"not the manifest");
    expect_error(
        store.commit_revision(forged).await,
        "revision id not from manifest",
        is_invalid,
    )?;
    commit_with_missing_blob(store, repo, author, current).await?;
    let stray = request(
        EntityId::generate(IdKind::Repo),
        MAIN,
        None,
        "stray",
        author,
        vec![],
    );
    expect_error(
        store.commit_revision(stray).await,
        "unknown repository",
        is_not_found,
    )?;
    let moved = head(store, repo, MAIN).await?;
    check(
        moved == Some(current),
        "rejected commits leave the ref alone",
    )
}

async fn commit_with_missing_blob<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    author: EntityId,
    current: Digest,
) -> Result<(), String> {
    let ghost = EntryRow {
        path: "ghost.bin".to_owned(),
        blake3: Digest::blake3_of(b"never stored"),
        size: 12,
        mode: "file".to_owned(),
    };
    let dangling = request(repo, MAIN, Some(current), "dangling", author, vec![ghost]);
    expect_error(
        store.commit_revision(dangling).await,
        "entry blob is not stored",
        is_invalid,
    )
}

async fn contention_has_one_winner<S: MetadataStore + 'static>(
    store: Arc<S>,
) -> Result<(), String> {
    let author = store
        .create_account(new_account("racer"))
        .await
        .map_err(ctx("racer"))?;
    let repo = store
        .create_repo(new_repo("racer", "race-repo"))
        .await
        .map_err(ctx("race repo"))?;
    let base = request(repo.id, RACE, None, "base", author.id, vec![]);
    let base_rev = base.revision_id;
    commit(store.as_ref(), base).await?;

    let mut tasks = Vec::with_capacity(RACERS);
    for n in 0..RACERS {
        let req = request(
            repo.id,
            RACE,
            Some(base_rev),
            &format!("racer-{n}"),
            author.id,
            vec![],
        );
        let revision = req.revision_id;
        let shared = Arc::clone(&store);
        tasks.push(tokio::spawn(async move {
            (revision, shared.commit_revision(req).await)
        }));
    }
    let mut outcomes = Vec::with_capacity(RACERS);
    for task in tasks {
        outcomes.push(task.await.map_err(ctx("join racer"))?);
    }
    let (wins, losses): (Vec<_>, Vec<_>) = outcomes.into_iter().partition(|(_, r)| r.is_ok());
    check(
        wins.len() == 1,
        &format!("exactly one racer wins, got {}", wins.len()),
    )?;
    check(losses.len() == RACERS - 1, "every other racer is refused")?;
    let (winner, previous) = match wins.as_slice() {
        [(rev, Ok(previous))] => (*rev, *previous),
        _ => return Err("the winner is missing".to_owned()),
    };
    check(previous == Some(base_rev), "the winner saw the base head")?;
    let all_lost = losses
        .iter()
        .all(|(_, outcome)| is_moved_to(outcome, winner));
    check(all_lost, "every loser sees the winner as the current head")?;
    check(
        head(store.as_ref(), repo.id, RACE).await? == Some(winner),
        "the ref ends at the winner",
    )
}

async fn audit_is_ordered_newest_first<S: MetadataStore>(store: &S) -> Result<(), String> {
    for action in ["sign-in", "token.create", "repo.create"] {
        store
            .append_audit(audit_event(action))
            .await
            .map_err(ctx("append audit"))?;
    }
    let events = store.list_audit(10).await.map_err(ctx("list audit"))?;
    let newest: Vec<&str> = events.iter().take(3).map(|e| e.action.as_str()).collect();
    check(
        newest == ["repo.create", "token.create", "sign-in"],
        "audit lists newest first",
    )?;
    let latest = store.list_audit(2).await.map_err(ctx("list audit"))?;
    check(
        latest.len() == 2 && latest[0].action == "repo.create",
        "a limit keeps the newest",
    )?;
    expect_error(
        store.append_audit(audit_event("")).await,
        "empty audit action",
        is_invalid,
    )
}

async fn accounts_round_trip_instance_admin<S: MetadataStore>(store: &S) -> Result<(), String> {
    for (handle, admin) in [("admin-yes", true), ("admin-no", false)] {
        let fresh = NewAccount {
            instance_admin: admin,
            ..new_account(handle)
        };
        let created = store
            .create_account(fresh)
            .await
            .map_err(ctx("create account"))?;
        check(
            created.instance_admin == admin,
            "instance_admin is stored as given",
        )?;
        let found = store
            .get_account(created.id)
            .await
            .map_err(ctx("get account"))?;
        check(
            found.as_ref() == Some(&created),
            "get_account returns the stored account",
        )?;
    }
    let unknown = store
        .get_account(EntityId::generate(IdKind::Account))
        .await
        .map_err(ctx("get unknown account"))?;
    check(unknown.is_none(), "an unknown account id reads as None")
}

async fn profile_updates_are_stored<S: MetadataStore>(store: &S) -> Result<(), String> {
    let user = store
        .create_account(new_account("profile-user"))
        .await
        .map_err(ctx("create profile user"))?;
    store
        .update_account_profile(user.id, "Renamed User", "renamed@example.test")
        .await
        .map_err(ctx("update profile"))?;
    let stored = store
        .get_account(user.id)
        .await
        .map_err(ctx("get profile user"))?
        .ok_or("profile user vanished")?;
    check(
        stored.display_name == "Renamed User" && stored.email == "renamed@example.test",
        "a profile update is stored",
    )?;
    check(
        stored.password_hash == user.password_hash
            && stored.handle == user.handle
            && stored.created_at == user.created_at,
        "a profile update keeps the other fields",
    )?;
    let missing = EntityId::generate(IdKind::Account);
    let gone = store
        .update_account_profile(missing, "Nobody", "nobody@example.test")
        .await;
    expect_error(gone, "profile update of a missing account", is_not_found)?;
    let blank = store
        .update_account_profile(user.id, "", "a@example.test")
        .await;
    expect_error(blank, "empty display name", is_invalid)?;
    let long_name = "n".repeat(101);
    let too_long = store
        .update_account_profile(user.id, &long_name, "a@example.test")
        .await;
    expect_error(too_long, "display name over 100 characters", is_invalid)?;
    let no_at = store
        .update_account_profile(user.id, "Name", "no-at-sign")
        .await;
    expect_error(no_at, "email without @", is_invalid)?;
    let long_email = format!("{}@example.test", "e".repeat(250));
    let wide = store
        .update_account_profile(user.id, "Name", &long_email)
        .await;
    expect_error(wide, "email over 254 characters", is_invalid)
}

async fn password_updates_are_stored<S: MetadataStore>(store: &S) -> Result<(), String> {
    let user = store
        .create_account(new_account("password-user"))
        .await
        .map_err(ctx("create password user"))?;
    store
        .update_password_hash(user.id, "argon2id$changed")
        .await
        .map_err(ctx("update password"))?;
    let stored = store
        .get_account(user.id)
        .await
        .map_err(ctx("get password user"))?
        .ok_or("password user vanished")?;
    check(
        stored.password_hash == "argon2id$changed",
        "a password update is stored",
    )?;
    let missing = EntityId::generate(IdKind::Account);
    let gone = store.update_password_hash(missing, "argon2id$x").await;
    expect_error(gone, "password update of a missing account", is_not_found)
}

async fn sessions_live_until_they_expire<S: MetadataStore>(store: &S) -> Result<(), String> {
    let account = store
        .create_account(new_account("session-user"))
        .await
        .map_err(ctx("session account"))?;
    let hash = hash_of("cookie-one");
    let expiry = "2026-12-16T11:00:00Z";
    store
        .create_session(new_session(&hash, account.id, expiry))
        .await
        .map_err(ctx("create session"))?;
    let live = store
        .get_live_session(&hash, "2026-12-16T10:59:59Z")
        .await
        .map_err(ctx("get session"))?;
    check(
        live.as_ref().is_some_and(|s| s.account_id == account.id),
        "a session is returned for its account before it expires",
    )?;
    check(
        live.as_ref().is_some_and(|s| is_canonical(&s.created_at)),
        "a session records a canonical creation time",
    )?;
    let at_expiry = store
        .get_live_session(&hash, expiry)
        .await
        .map_err(ctx("get session at expiry"))?;
    check(
        at_expiry.is_none(),
        "a session is gone at its expiry instant",
    )?;
    let after = store
        .get_live_session(&hash, "2026-12-16T11:00:01Z")
        .await
        .map_err(ctx("get session after expiry"))?;
    check(after.is_none(), "a session stays gone after its expiry")?;
    let orphan = store
        .create_session(new_session(
            &hash_of("cookie-orphan"),
            EntityId::generate(IdKind::Account),
            FAR_FUTURE,
        ))
        .await;
    expect_error(orphan, "session for a missing account", is_not_found)
}

async fn sessions_are_removed_in_bulk<S: MetadataStore>(store: &S) -> Result<(), String> {
    let user = store
        .create_account(new_account("bulk-user"))
        .await
        .map_err(ctx("bulk user"))?;
    let other = store
        .create_account(new_account("bulk-other"))
        .await
        .map_err(ctx("bulk other"))?;
    let single = hash_of("single");
    store
        .create_session(new_session(&single, user.id, FAR_FUTURE))
        .await
        .map_err(ctx("create single session"))?;
    store
        .delete_session(&single)
        .await
        .map_err(ctx("delete session"))?;
    let gone = store
        .get_live_session(&single, LOOKUP_NOW)
        .await
        .map_err(ctx("get deleted session"))?;
    check(gone.is_none(), "a deleted session is not returned")?;
    store
        .delete_session(&single)
        .await
        .map_err(ctx("delete missing session"))?;
    sessions_are_counted_per_account(store, &user, &other).await?;
    sessions_are_swept_when_expired(store, &other).await
}

/// Remove every session of one account and leave the other account's session alone.
async fn sessions_are_counted_per_account<S: MetadataStore>(
    store: &S,
    user: &crate::Account,
    other: &crate::Account,
) -> Result<(), String> {
    for n in 0..3 {
        let hash = hash_of(&format!("user-{n}"));
        store
            .create_session(new_session(&hash, user.id, FAR_FUTURE))
            .await
            .map_err(ctx("create user session"))?;
    }
    let kept = hash_of("other-session");
    store
        .create_session(new_session(&kept, other.id, FAR_FUTURE))
        .await
        .map_err(ctx("create other session"))?;
    let removed = store
        .delete_sessions_for_account(user.id)
        .await
        .map_err(ctx("delete account sessions"))?;
    check(removed == 3, "every session of the account is removed")?;
    let again = store
        .delete_sessions_for_account(user.id)
        .await
        .map_err(ctx("delete account sessions again"))?;
    check(again == 0, "a second removal finds nothing")?;
    let survivor = store
        .get_live_session(&kept, LOOKUP_NOW)
        .await
        .map_err(ctx("get other session"))?;
    check(survivor.is_some(), "another account's session survives")
}

/// Sweep sessions that expired at or before the cutoff and keep the rest.
async fn sessions_are_swept_when_expired<S: MetadataStore>(
    store: &S,
    other: &crate::Account,
) -> Result<(), String> {
    for (secret, expiry) in [
        ("lapsed-a", "2026-12-01T00:00:00Z"),
        ("lapsed-b", LOOKUP_NOW),
    ] {
        store
            .create_session(new_session(&hash_of(secret), other.id, expiry))
            .await
            .map_err(ctx("create lapsed session"))?;
    }
    let swept = store
        .delete_expired_sessions(LOOKUP_NOW)
        .await
        .map_err(ctx("sweep sessions"))?;
    check(swept == 2, "sessions expiring at or before now are swept")?;
    let again = store
        .delete_expired_sessions(LOOKUP_NOW)
        .await
        .map_err(ctx("sweep sessions again"))?;
    check(again == 0, "a second sweep finds nothing")?;
    let kept = store
        .get_live_session(&hash_of("other-session"), LOOKUP_NOW)
        .await
        .map_err(ctx("get kept session"))?;
    check(kept.is_some(), "live sessions survive the sweep")
}

async fn tokens_list_newest_first_and_look_up_live<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let owner = store
        .create_account(new_account("token-owner"))
        .await
        .map_err(ctx("token owner"))?;
    let other = store
        .create_account(new_account("token-other"))
        .await
        .map_err(ctx("token other"))?;
    let owner_key = owner.id.to_string();
    let ci_expiry = "2026-12-16T12:00:00Z";
    let ci = store
        .create_token(new_token(
            &owner_key,
            "ci",
            hash_of("tok-ci"),
            &["models:read"],
            ci_expiry,
        ))
        .await
        .map_err(ctx("create ci token"))?;
    let laptop = store
        .create_token(new_token(
            &owner_key,
            "laptop",
            hash_of("tok-laptop"),
            &["models:read", "models:write"],
            FAR_FUTURE,
        ))
        .await
        .map_err(ctx("create laptop token"))?;
    check(
        ci.id.kind() == IdKind::Token && is_canonical(&ci.created_at),
        "a token has a tok_ id and a canonical creation time",
    )?;
    check(
        ci.last_used_at.is_none() && ci.scopes == ["models:read"],
        "a new token is unused and keeps its scopes",
    )?;
    let listed = store
        .list_tokens(&owner_key)
        .await
        .map_err(ctx("list tokens"))?;
    let ids: Vec<EntityId> = listed.iter().map(|t| t.id).collect();
    check(ids == [laptop.id, ci.id], "tokens are listed newest first")?;
    let none = store
        .list_tokens(&other.id.to_string())
        .await
        .map_err(ctx("list other tokens"))?;
    check(none.is_empty(), "tokens are listed per owner")?;
    tokens_are_live_until_expiry(store, &ci, &hash_of("tok-ci")).await
}

/// A token is returned as created while live, and refused from its expiry instant on.
async fn tokens_are_live_until_expiry<S: MetadataStore>(
    store: &S,
    token: &Token,
    hash: &str,
) -> Result<(), String> {
    let live = store
        .get_live_token(hash, LOOKUP_NOW)
        .await
        .map_err(ctx("get live token"))?;
    check(
        live.as_ref() == Some(token),
        "a live token is returned as created",
    )?;
    let lapsed = store
        .get_live_token(hash, &token.expires_at)
        .await
        .map_err(ctx("get lapsed token"))?;
    check(lapsed.is_none(), "a token is refused at its expiry instant")
}

async fn tokens_are_touched_and_revoked_by_owner<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let owner = store
        .create_account(new_account("revoke-owner"))
        .await
        .map_err(ctx("revoke owner"))?;
    let other = store
        .create_account(new_account("revoke-other"))
        .await
        .map_err(ctx("revoke other"))?;
    let owner_key = owner.id.to_string();
    let other_key = other.id.to_string();
    let deploy = hash_of("tok-deploy");
    let token = store
        .create_token(new_token(
            &owner_key,
            "deploy",
            deploy.clone(),
            &["models:write"],
            FAR_FUTURE,
        ))
        .await
        .map_err(ctx("create deploy token"))?;
    store
        .touch_token(token.id, "2026-12-16T10:05:00Z")
        .await
        .map_err(ctx("touch token"))?;
    let touched = store
        .get_live_token(&deploy, LOOKUP_NOW)
        .await
        .map_err(ctx("get touched token"))?;
    check(
        touched.and_then(|t| t.last_used_at).as_deref() == Some("2026-12-16T10:05:00Z"),
        "touching a token sets last_used_at",
    )?;
    tokens_are_revoked_by_owner_only(store, &owner_key, &other_key, token.id, &deploy).await
}

/// Only the owner can revoke a token; a revoked token is gone for good.
async fn tokens_are_revoked_by_owner_only<S: MetadataStore>(
    store: &S,
    owner_key: &str,
    other_key: &str,
    token_id: EntityId,
    deploy: &str,
) -> Result<(), String> {
    let wrong = store
        .revoke_token(other_key, token_id)
        .await
        .map_err(ctx("revoke by wrong owner"))?;
    check(!wrong, "another owner cannot revoke a token")?;
    let still = store
        .get_live_token(deploy, LOOKUP_NOW)
        .await
        .map_err(ctx("get token after refused revoke"))?;
    check(still.is_some(), "a refused revoke leaves the token live")?;
    let revoked = store
        .revoke_token(owner_key, token_id)
        .await
        .map_err(ctx("revoke by owner"))?;
    check(revoked, "the owner revokes a token")?;
    let dead = store
        .get_live_token(deploy, LOOKUP_NOW)
        .await
        .map_err(ctx("get revoked token"))?;
    check(dead.is_none(), "a revoked token is not returned")?;
    let listed = store
        .list_tokens(owner_key)
        .await
        .map_err(ctx("list after revoke"))?;
    check(listed.is_empty(), "a revoked token is no longer listed")?;
    let again = store
        .revoke_token(owner_key, token_id)
        .await
        .map_err(ctx("revoke again"))?;
    check(!again, "revoking twice reports nothing removed")
}

async fn token_names_and_hashes_are_checked<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = store
        .create_account(new_account("name-owner"))
        .await
        .map_err(ctx("name owner"))?;
    let other = store
        .create_account(new_account("name-other"))
        .await
        .map_err(ctx("name other"))?;
    let owner_key = owner.id.to_string();
    let other_key = other.id.to_string();
    store
        .create_token(new_token(
            &owner_key,
            "laptop",
            hash_of("tok-first"),
            &["models:read"],
            FAR_FUTURE,
        ))
        .await
        .map_err(ctx("create laptop token"))?;
    let dup = store
        .create_token(new_token(
            &owner_key,
            "laptop",
            hash_of("tok-second"),
            &[],
            FAR_FUTURE,
        ))
        .await;
    expect_error(dup, "duplicate token name for one owner", is_name_taken)?;
    let shared = store
        .create_token(new_token(
            &other_key,
            "laptop",
            hash_of("tok-third"),
            &[],
            FAR_FUTURE,
        ))
        .await;
    check(shared.is_ok(), "another owner may reuse a token name")?;
    for bad_hash in ["abc".to_owned(), "A".repeat(64), "g".repeat(64)] {
        let refused = store
            .create_token(new_token(&owner_key, "bad-hash", bad_hash, &[], FAR_FUTURE))
            .await;
        expect_error(refused, "malformed token hash", is_invalid)?;
    }
    let nameless = store
        .create_token(new_token(
            &owner_key,
            "",
            hash_of("tok-nameless"),
            &[],
            FAR_FUTURE,
        ))
        .await;
    expect_error(nameless, "empty token name", is_invalid)
}

/// Stage a blob and return the entry that refers to it.
pub(crate) async fn stage<S: MetadataStore>(
    store: &S,
    path: &str,
    data: &[u8],
) -> Result<EntryRow, String> {
    store
        .put_blob_record(blob_record(data))
        .await
        .map_err(ctx("stage blob"))?;
    Ok(EntryRow {
        path: path.to_owned(),
        blake3: Digest::blake3_of(data),
        size: data.len() as u64,
        mode: "file".to_owned(),
    })
}

/// Build a commit whose manifest is determined by `label`.
pub(crate) fn request(
    repo: EntityId,
    ref_name: &str,
    expected: Option<Digest>,
    label: &str,
    author: EntityId,
    entries: Vec<EntryRow>,
) -> CommitRequest {
    let manifest_bytes = format!(r#"{{"format":1,"message":"{label}"}}"#).into_bytes();
    CommitRequest {
        repo_id: repo,
        ref_name: ref_name.to_owned(),
        expected_head: expected,
        revision_id: Digest::blake3_of(&manifest_bytes),
        manifest_bytes,
        author,
        created_at: CREATED_AT.to_owned(),
        entries,
        signatures: Vec::new(),
    }
}

pub(crate) fn new_account(handle: &str) -> NewAccount {
    NewAccount {
        handle: handle.to_owned(),
        display_name: "Test account".to_owned(),
        email: "test@example.test".to_owned(),
        password_hash: "argon2id$test".to_owned(),
        instance_admin: false,
    }
}

pub(crate) fn new_repo(namespace: &str, name: &str) -> NewRepo {
    NewRepo {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        visibility: Visibility::Private,
        storage_backend: "local".to_owned(),
    }
}

/// The lowercase hex SHA-256 of a test secret, which is what stores keep.
fn hash_of(secret: &str) -> String {
    Digest::sha256_of(secret.as_bytes()).hex()
}

fn new_session(id_hash: &str, account: EntityId, expires_at: &str) -> NewSession {
    NewSession {
        id_hash: id_hash.to_owned(),
        account_id: account,
        ip: Some("203.0.113.7".to_owned()),
        user_agent: Some("conformance".to_owned()),
        expires_at: expires_at.to_owned(),
    }
}

fn new_token(
    owner: &str,
    name: &str,
    token_hash: String,
    scopes: &[&str],
    expires_at: &str,
) -> NewToken {
    NewToken {
        owner_id: owner.to_owned(),
        name: name.to_owned(),
        token_hash,
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        namespaces: Vec::new(),
        expires_at: expires_at.to_owned(),
    }
}

pub(crate) fn blob_record(data: &[u8]) -> BlobRecord {
    BlobRecord {
        blake3: Digest::blake3_of(data),
        sha256: Some(Digest::sha256_of(data)),
        size: data.len() as u64,
        backend: "local".to_owned(),
    }
}

fn audit_event(action: &str) -> AuditEvent {
    AuditEvent {
        at: CREATED_AT.to_owned(),
        actor: "system".to_owned(),
        action: action.to_owned(),
        target: String::new(),
        detail: String::new(),
        ip: None,
    }
}

pub(crate) async fn commit<S: MetadataStore>(
    store: &S,
    req: CommitRequest,
) -> Result<Option<Digest>, String> {
    store.commit_revision(req).await.map_err(ctx("commit"))
}

pub(crate) async fn head<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    name: &str,
) -> Result<Option<Digest>, String> {
    store.get_ref(repo, name).await.map_err(ctx("get ref"))
}

/// Build a message prefix for a failed store call.
pub(crate) fn ctx<E: Display>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what} failed: {e}")
}

pub(crate) fn check(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("check failed: {what}"))
    }
}

fn expect_error<T: Debug>(
    result: Result<T, MetaError>,
    what: &str,
    want: fn(&MetaError) -> bool,
) -> Result<(), String> {
    match result {
        Err(ref e) if want(e) => Ok(()),
        other => Err(format!("check failed: {what}: got {other:?}")),
    }
}

fn expect_moved(
    result: Result<Option<Digest>, MetaError>,
    current: Option<Digest>,
) -> Result<(), String> {
    match result {
        Err(MetaError::RefMoved { current: actual }) if actual == current => Ok(()),
        other => Err(format!(
            "check failed: expected RefMoved at {current:?}, got {other:?}"
        )),
    }
}

fn is_moved_to(outcome: &Result<Option<Digest>, MetaError>, head: Digest) -> bool {
    matches!(outcome, Err(MetaError::RefMoved { current: Some(c) }) if *c == head)
}

fn is_name_taken(e: &MetaError) -> bool {
    matches!(e, MetaError::NameTaken)
}

fn is_not_found(e: &MetaError) -> bool {
    matches!(e, MetaError::NotFound)
}

fn is_invalid(e: &MetaError) -> bool {
    matches!(e, MetaError::Invalid(_))
}
