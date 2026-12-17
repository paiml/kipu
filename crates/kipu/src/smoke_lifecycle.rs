// SPDX-License-Identifier: Apache-2.0
//! The lifecycle steps of `kipu smoke`: tags, View-only files, purging bytes, and soft and hard
//! deletion. The tag and View-only steps use the smoke model; the purge and delete steps share a
//! throwaway model named after the run, which the context carries from one to the other.
//!
//! These steps change visibility and delete models, so the token needs the `models:admin` scope.

use anyhow::{anyhow, bail, Result};
use kipu_client::{ClientError, Digest, PurgeTarget, PushOptions, RefKind};
use kipu_core::wire::TreeResponse;
use reqwest::header::RANGE;
use reqwest::Response;

use crate::smoke::{Context, Outcome, StepResult, BRANCH, MODEL};
use crate::smoke_steps::{client_error, expect_last_commit, expect_status, message, Problem};
use crate::smoke_support as support;

/// Repository path of the small file whose bytes the purge step removes.
const SECRET: &str = "secret.bin";
/// Repository path of the same bytes under another name, pushed after the purge.
const AGAIN: &str = "again.bin";
/// Length of the purged file in bytes.
const SECRET_LEN: u64 = 256;
/// Why the smoke test purges bytes, as recorded in the audit log.
const REASON: &str = "kipu smoke test";
/// Bytes of the large file that the View-only step downloads.
const SPAN: u64 = 16;

/// The tag that a run creates and deletes.
pub(crate) fn tag_name(run_id: u64) -> String {
    format!("smoke-{run_id}")
}

/// The name of the throwaway model of a run.
pub(crate) fn throwaway_name(run_id: u64) -> String {
    format!("{MODEL}-{run_id}")
}

/// Step 11: a tag on the first revision keeps `run.json` as the first push wrote it while `main`
/// moves on. The same tag cannot be created twice. The tag is deleted at the end.
pub(crate) async fn tag(ctx: &mut Context) -> StepResult {
    let name = tag_name(ctx.run_id);
    let first = ctx
        .first_revision
        .ok_or_else(|| anyhow!("the push step did not record the first revision"))?;
    ctx.client
        .create_tag(&ctx.handle, MODEL, &name, first)
        .await
        .map_err(client_error)?;
    let checked = check_tag(ctx, &name, first).await;
    let removed = ctx
        .client
        .delete_ref(&ctx.handle, MODEL, RefKind::Tag, &name)
        .await
        .map_err(client_error);
    checked.and(removed)?;
    Ok(Outcome::Passed(None))
}

async fn check_tag(ctx: &Context, name: &str, first: Digest) -> Result<()> {
    let refs = ctx
        .client
        .refs(&ctx.handle, MODEL)
        .await
        .map_err(client_error)?;
    let full = format!("refs/tags/{name}");
    if !refs
        .refs
        .iter()
        .any(|r| r.name == full && r.revision == first)
    {
        bail!("the references do not list {full} at the first revision");
    }
    check_tag_tree(ctx, name, first).await?;
    let tree = tree_at(ctx, MODEL, BRANCH).await?;
    expect_last_commit(&tree, support::RUN, &message(ctx, "update"))?;
    expect_conflict(ctx, name, first).await
}

/// The tree at the tag is the first revision, and its `run.json` is the first push's document.
async fn check_tag_tree(ctx: &Context, name: &str, first: Digest) -> Result<()> {
    let tree = tree_at(ctx, MODEL, name).await?;
    if tree.revision != first {
        bail!("the tree at the tag is not the first revision");
    }
    expect_last_commit(&tree, support::RUN, &message(ctx, "initial"))?;
    let expected = Digest::blake3_of(support::run_document(ctx.run_id, 1).as_bytes());
    let entry = tree.entries.iter().find(|e| e.path == support::RUN);
    if entry.map(|e| e.blake3) != Some(expected) {
        bail!("run.json at the tag differs from the first push");
    }
    Ok(())
}

/// The tree of `model` at a branch, a tag or a revision.
async fn tree_at(ctx: &Context, model: &str, revision: &str) -> Result<TreeResponse> {
    let tree = ctx.client.tree(&ctx.handle, model, revision).await;
    tree.map_err(client_error)
}

/// Creating a tag that exists fails with a problem of status 409.
async fn expect_conflict(ctx: &Context, name: &str, first: Digest) -> Result<()> {
    match ctx.client.create_tag(&ctx.handle, MODEL, name, first).await {
        Err(ClientError::Problem { status: 409, .. }) => Ok(()),
        Err(err) => Err(client_error(err)),
        Ok(_) => bail!("a second tag with the same name was accepted"),
    }
}

/// Step 12: a View-only model shows its tree to anyone but refuses its large file, with or
/// without a `Range` header, while the token holder still downloads a range. The model goes back
/// to private even when a check fails.
pub(crate) async fn view_only(ctx: &mut Context) -> StepResult {
    set_visibility(ctx, "view_only").await?;
    let checked = check_view_only(ctx).await;
    let restored = set_visibility(ctx, "private").await;
    checked.and(restored)?;
    Ok(Outcome::Passed(None))
}

async fn set_visibility(ctx: &Context, keyword: &str) -> Result<()> {
    let done = ctx
        .client
        .set_visibility(&ctx.handle, MODEL, keyword)
        .await
        .map_err(client_error)?;
    if done.visibility != keyword {
        bail!("the visibility is {:?}, not {keyword:?}", done.visibility);
    }
    Ok(())
}

async fn check_view_only(ctx: &Context) -> Result<()> {
    let tree = ctx
        .http
        .get(ctx.url(&format!(
            "/api/v1/models/{}/{MODEL}/tree/{BRANCH}",
            ctx.handle
        )))
        .send()
        .await?;
    expect_status(&tree, 200)?;
    let file = ctx.url(&resolve_path(&ctx.handle, MODEL, support::LARGE));
    let plain = ctx.http.get(&file).send().await?;
    expect_problem(plain, 403, "/view-only").await?;
    let ranged = ctx
        .http
        .get(&file)
        .header(RANGE, "bytes=0-15")
        .send()
        .await?;
    expect_problem(ranged, 403, "/view-only").await?;
    let source = ctx.source().join(support::LARGE);
    let bytes = ctx
        .client
        .download_range(&ctx.handle, MODEL, BRANCH, support::LARGE, 0, SPAN - 1)
        .await
        .map_err(client_error)?;
    if !support::matches_at(&source, 0, &bytes)? {
        bail!("the token holder's range differs from the source");
    }
    Ok(())
}

/// The path that serves one file of a model on the default branch.
fn resolve_path(handle: &str, model: &str, file: &str) -> String {
    format!("/models/{handle}/{model}/resolve/{BRANCH}/{file}")
}

/// Fail unless the answer has `status` and a problem type that ends with `suffix`.
async fn expect_problem(answer: Response, status: u16, suffix: &str) -> Result<()> {
    expect_status(&answer, status)?;
    let problem: Problem = answer.json().await?;
    if !problem.kind.ends_with(suffix) {
        bail!(
            "the problem type is {:?}, expected one ending {suffix:?}",
            problem.kind
        );
    }
    Ok(())
}

/// Step 13: purge the bytes of a file of the throwaway model. A preview changes nothing, the
/// confirmed purge makes reads answer 410 and the tree say `purged`, and the same bytes cannot be
/// pushed again.
pub(crate) async fn purge(ctx: &mut Context) -> StepResult {
    let name = throwaway_name(ctx.run_id);
    ctx.client
        .create_model(&ctx.handle, &name, Some("private"))
        .await
        .map_err(client_error)?;
    ctx.throwaway = Some(name.clone());
    let bytes = push_secret(ctx, &name).await?;
    preview_purge(ctx, &name, &bytes).await?;
    confirm_purge(ctx, &name).await?;
    check_purged(ctx, &name).await?;
    check_reupload_refused(ctx, &name, &bytes).await?;
    Ok(Outcome::Passed(None))
}

/// Push a file of fresh random bytes to the throwaway model and return its bytes.
async fn push_secret(ctx: &Context, name: &str) -> Result<Vec<u8>> {
    let dir = ctx.scratch.join("throwaway");
    std::fs::create_dir_all(&dir)?;
    support::write_random_file(&dir.join(SECRET), SECRET_LEN, ctx.run_id.wrapping_add(7))?;
    let bytes = std::fs::read(dir.join(SECRET))?;
    push_dir(ctx, name, &dir, "secret").await?;
    Ok(bytes)
}

async fn push_dir(
    ctx: &Context,
    name: &str,
    dir: &std::path::Path,
    label: &str,
) -> Result<(), ClientError> {
    let options = PushOptions {
        branch: BRANCH.to_owned(),
        message: message(ctx, label),
        ..PushOptions::default()
    };
    ctx.client
        .push(&ctx.handle, name, dir, &options)
        .await
        .map(|_| ())
}

fn secret_target() -> PurgeTarget {
    PurgeTarget::Path {
        path: SECRET.to_owned(),
        revision: None,
    }
}

/// A preview names the blob, its size and the repository, and the bytes stay downloadable.
async fn preview_purge(ctx: &Context, name: &str, bytes: &[u8]) -> Result<()> {
    let preview = ctx
        .client
        .purge_file(&ctx.handle, name, secret_target(), REASON, false)
        .await
        .map_err(client_error)?;
    let listed = preview
        .repositories
        .contains(&format!("{}/{name}", ctx.handle));
    if preview.purged || !listed || preview.size != SECRET_LEN {
        bail!("the preview is not a plain description of the file: {preview:?}");
    }
    if preview.blake3 != Digest::blake3_of(bytes) {
        bail!("the preview names another blob than the pushed file");
    }
    let head = ctx
        .client
        .download_range(&ctx.handle, name, BRANCH, SECRET, 0, SPAN - 1)
        .await
        .map_err(client_error)?;
    if head != bytes[..head.len()] {
        bail!("the file changed after a preview");
    }
    Ok(())
}

async fn confirm_purge(ctx: &Context, name: &str) -> Result<()> {
    let done = ctx
        .client
        .purge_file(&ctx.handle, name, secret_target(), REASON, true)
        .await
        .map_err(client_error)?;
    if !done.purged {
        bail!("the confirmed purge did not remove the bytes");
    }
    Ok(())
}

/// Reading answers 410 `purged`, and the tree marks the entry as purged.
async fn check_purged(ctx: &Context, name: &str) -> Result<()> {
    let answer = ctx
        .http
        .get(ctx.url(&resolve_path(&ctx.handle, name, SECRET)))
        .bearer_auth(&ctx.token)
        .send()
        .await?;
    expect_problem(answer, 410, "/purged").await?;
    let tree = tree_at(ctx, name, BRANCH).await?;
    let state = tree
        .entries
        .iter()
        .find(|e| e.path == SECRET)
        .map(|e| e.state.as_str());
    if state != Some("purged") {
        bail!("the tree gives {SECRET} the state {state:?}, expected \"purged\"");
    }
    Ok(())
}

/// Pushing the purged bytes under another name is refused with a problem of status 410.
async fn check_reupload_refused(ctx: &Context, name: &str, bytes: &[u8]) -> Result<()> {
    let dir = ctx.scratch.join("throwaway-again");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(AGAIN), bytes)?;
    match push_dir(ctx, name, &dir, "again").await {
        Err(ClientError::Problem { status: 410, .. }) => Ok(()),
        Err(err) => Err(client_error(err)),
        Ok(()) => bail!("the purged bytes were accepted again"),
    }
}

/// Step 14: soft delete the throwaway model, restore it, delete it again. An instance
/// administrator's token then removes it for good and reuses its name; any other token leaves it
/// soft-deleted and says so.
pub(crate) async fn delete_restore(ctx: &mut Context) -> StepResult {
    let name = ctx
        .throwaway
        .clone()
        .ok_or_else(|| anyhow!("the purge step did not make the throwaway model"))?;
    soft_delete(ctx, &name).await?;
    expect_gone(ctx, &name).await?;
    expect_listed(ctx, &name, true).await?;
    ctx.client
        .restore_model(&ctx.handle, &name)
        .await
        .map_err(client_error)?;
    ctx.client
        .get_model(&ctx.handle, &name)
        .await
        .map_err(client_error)?;
    soft_delete(ctx, &name).await?;
    finish_delete(ctx, &name).await
}

async fn soft_delete(ctx: &Context, name: &str) -> Result<()> {
    let done = ctx
        .client
        .delete_model(&ctx.handle, name)
        .await
        .map_err(client_error)?;
    if done.state != "soft_deleted" || done.restorable_until.is_none() {
        bail!("the delete answered {done:?}");
    }
    Ok(())
}

/// `GET` of the model answers 404.
async fn expect_gone(ctx: &Context, name: &str) -> Result<()> {
    match ctx.client.get_model(&ctx.handle, name).await {
        Err(ClientError::Problem { status: 404, .. }) => Ok(()),
        Err(err) => Err(client_error(err)),
        Ok(_) => bail!("{name} is still readable after its deletion"),
    }
}

/// Whether the deleted models list the model must equal `want`.
async fn expect_listed(ctx: &Context, name: &str, want: bool) -> Result<()> {
    let deleted = ctx.client.deleted_models().await.map_err(client_error)?;
    let found = deleted
        .models
        .iter()
        .any(|m| m.namespace == ctx.handle && m.name == name);
    if found != want {
        bail!(
            "the deleted models {} {name}",
            if found { "list" } else { "do not list" }
        );
    }
    Ok(())
}

async fn finish_delete(ctx: &mut Context, name: &str) -> StepResult {
    let who = ctx.client.whoami().await.map_err(client_error)?;
    if !who.instance_admin {
        return Ok(Outcome::Passed(Some(format!(
            "the token is not an instance administrator, so {name} stays soft-deleted"
        ))));
    }
    hard_delete(ctx, name).await?;
    ctx.client
        .create_model(&ctx.handle, name, Some("private"))
        .await
        .map_err(client_error)?;
    ctx.client
        .delete_model(&ctx.handle, name)
        .await
        .map_err(client_error)?;
    hard_delete(ctx, name).await?;
    ctx.throwaway = None;
    Ok(Outcome::Passed(None))
}

/// Remove a soft-deleted model for good and check that it left the deleted models.
async fn hard_delete(ctx: &Context, name: &str) -> Result<()> {
    ctx.client
        .hard_delete_model(&ctx.handle, name)
        .await
        .map_err(client_error)?;
    expect_listed(ctx, name, false).await
}
