// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for the list of accounts, the administrator role and the instance totals.
//! Called from `run_conformance`.

use kipu_core::{EntityId, IdKind};

use crate::conformance::{check, commit, ctx, new_account, new_repo, request, stage, MAIN};
use crate::{AdminChange, MetadataStore, NewAccount};

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    accounts_are_listed_by_handle(store).await?;
    the_last_administrator_keeps_the_role(store).await?;
    totals_count_models_bytes_and_accounts(store).await
}

async fn accounts_are_listed_by_handle<S: MetadataStore>(store: &S) -> Result<(), String> {
    for handle in ["zz-list", "aa-list"] {
        store
            .create_account(new_account(handle))
            .await
            .map_err(ctx("create listed account"))?;
    }
    let all = store
        .list_accounts(1000)
        .await
        .map_err(ctx("list accounts"))?;
    let handles: Vec<&str> = all.iter().map(|a| a.handle.as_str()).collect();
    let mut sorted = handles.clone();
    sorted.sort_unstable();
    check(handles == sorted, "accounts are listed by handle")?;
    check(
        handles.contains(&"aa-list") && handles.contains(&"zz-list"),
        "every account is listed",
    )?;
    let first = store
        .list_accounts(1)
        .await
        .map_err(ctx("list one account"))?;
    check(first.len() == 1, "the limit caps the list")
}

async fn the_last_administrator_keeps_the_role<S: MetadataStore>(store: &S) -> Result<(), String> {
    let existing = store
        .list_accounts(1000)
        .await
        .map_err(ctx("list admins"))?;
    let others: Vec<EntityId> = existing
        .iter()
        .filter(|a| a.instance_admin)
        .map(|a| a.id)
        .collect();
    let one = admin_account(store, "root-one", true).await?;
    let two = admin_account(store, "root-two", false).await?;
    check(
        change(store, two, true).await? == AdminChange::Changed,
        "an account is promoted",
    )?;
    check(
        change(store, two, true).await? == AdminChange::Unchanged,
        "promoting twice changes nothing",
    )?;
    for id in &others {
        change(store, *id, false).await?;
    }
    check(
        change(store, one, false).await? == AdminChange::Changed,
        "an administrator is demoted",
    )?;
    check(
        change(store, two, false).await? == AdminChange::LastAdmin,
        "the last administrator cannot be demoted",
    )?;
    let still = store.get_account(two).await.map_err(ctx("get admin"))?;
    check(
        still.is_some_and(|a| a.instance_admin),
        "the last administrator is still one",
    )?;
    let missing = EntityId::generate(IdKind::Account);
    check(
        change(store, missing, true).await? == AdminChange::NotFound,
        "an unknown account is not found",
    )
}

async fn admin_account<S: MetadataStore>(
    store: &S,
    handle: &str,
    admin: bool,
) -> Result<EntityId, String> {
    let account = store
        .create_account(NewAccount {
            instance_admin: admin,
            ..new_account(handle)
        })
        .await
        .map_err(ctx("create admin account"))?;
    Ok(account.id)
}

async fn change<S: MetadataStore>(
    store: &S,
    id: EntityId,
    admin: bool,
) -> Result<AdminChange, String> {
    store
        .set_instance_admin(id, admin)
        .await
        .map_err(ctx("set instance admin"))
}

async fn totals_count_models_bytes_and_accounts<S: MetadataStore>(store: &S) -> Result<(), String> {
    let before = store.system_stats().await.map_err(ctx("stats before"))?;
    let account = store
        .create_account(new_account("stats-owner"))
        .await
        .map_err(ctx("stats account"))?;
    let repo = store
        .create_repo(new_repo("stats-owner", "model"))
        .await
        .map_err(ctx("stats repo"))?;
    let entries = vec![stage(store, "w.bin", b"twelve bytes").await?];
    commit(
        store,
        request(repo.id, MAIN, None, "first", account.id, entries),
    )
    .await?;
    let after = store.system_stats().await.map_err(ctx("stats after"))?;
    check(after.models == before.models + 1, "a model is counted")?;
    check(
        after.revisions == before.revisions + 1,
        "a commit is counted",
    )?;
    check(after.blobs == before.blobs + 1, "a stored file is counted")?;
    check(
        after.blob_bytes == before.blob_bytes + 12,
        "stored bytes are summed",
    )?;
    check(
        after.accounts == before.accounts + 1,
        "an account is counted",
    )?;
    check(after.admins >= 1, "the administrators are counted")?;
    check(
        after.deleted_models == before.deleted_models,
        "nothing is deleted yet",
    )
}
