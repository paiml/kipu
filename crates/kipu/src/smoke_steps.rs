// SPDX-License-Identifier: Apache-2.0
//! The steps of `kipu smoke`, one function each, in the order the run makes them. A step returns
//! how it went, or the reason it failed. Shared helpers for their checks are at the end.

use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use kipu_client::{ClientError, Digest, PullOptions, PullReport, PushOptions, PushReport};
use kipu_core::wire::{ModelList, TreeResponse, PROTOCOL_HEADER, PROTOCOL_VERSION};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Response, StatusCode};
use serde::Deserialize;

use crate::output;
use crate::smoke::{Context, Outcome, StepResult, BRANCH, MODEL};
use crate::smoke_support as support;

/// The answer of `/healthz`.
#[derive(Debug, Deserialize)]
struct Health {
    status: String,
    version: String,
}

/// The part of a problem document that the checks read.
#[derive(Debug, Deserialize)]
pub(crate) struct Problem {
    #[serde(rename = "type", default)]
    pub(crate) kind: String,
}

/// Step 1: `/healthz` answers 200 with status `ok`. The version is shown.
pub(crate) async fn health(ctx: &mut Context) -> StepResult {
    let answer = ctx.http.get(ctx.url("/healthz")).send().await?;
    expect_status(&answer, 200)?;
    let body: Health = answer.json().await?;
    if body.status != "ok" {
        bail!("the status is {:?}, not \"ok\"", body.status);
    }
    Ok(Outcome::Passed(Some(format!(
        "server version {}",
        body.version
    ))))
}

/// Step 2: the token signs in, and its account gives the namespace of the other steps.
pub(crate) async fn identity(ctx: &mut Context) -> StepResult {
    let who = ctx.client.whoami().await.map_err(client_error)?;
    if who.handle.is_empty() {
        bail!("the token belongs to an account without a handle");
    }
    ctx.handle = who.handle;
    Ok(Outcome::Passed(None))
}

/// Step 3: a newer protocol version is refused with `unsupported-protocol`, and a malformed
/// bearer token is refused with 401.
pub(crate) async fn protocol_guard(ctx: &mut Context) -> StepResult {
    let newer = ctx
        .http
        .get(ctx.url("/api/v1/whoami"))
        .header(PROTOCOL_HEADER, "99")
        .send()
        .await?;
    expect_status(&newer, 400)?;
    let problem: Problem = newer.json().await?;
    if !problem.kind.ends_with("/unsupported-protocol") {
        bail!(
            "the problem type is {:?}, not unsupported-protocol",
            problem.kind
        );
    }
    let malformed = ctx
        .http
        .get(ctx.url("/api/v1/whoami"))
        .header(PROTOCOL_HEADER, PROTOCOL_VERSION.to_string())
        .bearer_auth("kipu_malformed")
        .send()
        .await?;
    expect_status(&malformed, 401)?;
    Ok(Outcome::Passed(None))
}

/// Step 4: the smoke model exists, and is created as private when it does not.
pub(crate) async fn model(ctx: &mut Context) -> StepResult {
    match ctx.client.get_model(&ctx.handle, MODEL).await {
        Ok(_) => {}
        Err(ClientError::Problem { status: 404, .. }) => {
            ctx.client
                .create_model(&ctx.handle, MODEL, Some("private"))
                .await
                .map_err(client_error)?;
        }
        Err(err) => return Err(client_error(err)),
    }
    Ok(Outcome::Passed(None))
}

/// Step 5: generate fresh files and push them to `main`.
pub(crate) async fn push(ctx: &mut Context) -> StepResult {
    let dir = ctx.source();
    support::write_source(&dir, ctx.run_id, ctx.large_mib)?;
    let report = commit_source(ctx, "initial").await?;
    if report.unchanged {
        bail!("fresh content was reported as unchanged");
    }
    ctx.first_revision = Some(report.revision);
    Ok(Outcome::Passed(None))
}

/// Step 6: pull `main` into a new directory with an empty cache. Every file must match its source.
pub(crate) async fn pull(ctx: &mut Context) -> StepResult {
    let dest = ctx.scratch.join("pull-cold");
    let report = pull_main(ctx, &dest).await?;
    check_pulled_revision(ctx, report.revision)?;
    if report.files != support::SOURCE_FILES.len() {
        bail!("the pull has {} files", report.files);
    }
    support::same_files(&ctx.source(), &dest)?;
    Ok(Outcome::Passed(None))
}

/// Step 7: pull again into a third directory with the same cache. Nothing is downloaded.
pub(crate) async fn warm_pull(ctx: &mut Context) -> StepResult {
    let dest = ctx.scratch.join("pull-warm");
    let report = pull_main(ctx, &dest).await?;
    if report.downloaded_files != 0 {
        bail!("the warm pull downloaded {} files", report.downloaded_files);
    }
    support::same_files(&ctx.source(), &dest)?;
    Ok(Outcome::Passed(None))
}

/// Step 8: the large file in two halves and its last byte, each equal to the same bytes of the
/// source. This proves the server side of resuming an interrupted download.
pub(crate) async fn ranges(ctx: &mut Context) -> StepResult {
    let source = ctx.source().join(support::LARGE);
    let size = fs::metadata(&source)
        .context("reading the size of the large file")?
        .len();
    if size < 2 {
        bail!("the large file is too small to split");
    }
    let half = size / 2;
    fetch_span(ctx, &source, 0, half - 1).await?;
    fetch_span(ctx, &source, half, size - 1).await?;
    fetch_span(ctx, &source, size - 1, size - 1).await?;
    Ok(Outcome::Passed(None))
}

/// Step 9: committing the same files again reports no change.
pub(crate) async fn unchanged_push(ctx: &mut Context) -> StepResult {
    let report = commit_source(ctx, "initial").await?;
    if !report.unchanged {
        bail!(
            "the same files were committed again, uploading {} files",
            report.uploaded_files
        );
    }
    Ok(Outcome::Passed(None))
}

/// Step 10: a changed file makes a new commit after the first, and the history and the tree say
/// which commit changed which file.
pub(crate) async fn second_commit(ctx: &mut Context) -> StepResult {
    let run_file = ctx.source().join(support::RUN);
    fs::write(&run_file, support::run_document(ctx.run_id, 2)).context("rewriting run.json")?;
    let report = commit_source(ctx, "update").await?;
    if report.unchanged {
        bail!("a changed file was reported as unchanged");
    }
    if report.previous != ctx.first_revision {
        bail!("the new commit does not follow the first push");
    }
    let initial = message(ctx, "initial");
    let update = message(ctx, "update");
    check_history(ctx, &update, &initial).await?;
    check_last_changes(ctx, &update, &initial).await?;
    Ok(Outcome::Passed(None))
}

/// Step 15: anonymous requests cannot see the private model, by API, by page or in the listing.
pub(crate) async fn visibility(ctx: &mut Context) -> StepResult {
    let api = ctx
        .http
        .get(ctx.url(&format!("/api/v1/models/{}/{MODEL}", ctx.handle)))
        .send()
        .await?;
    expect_status(&api, 404)?;
    let page = ctx
        .http
        .get(ctx.url(&format!("/models/{}/{MODEL}", ctx.handle)))
        .header(ACCEPT, "text/html")
        .send()
        .await?;
    expect_status(&page, 404)?;
    let list = ctx.http.get(ctx.url("/api/v1/models")).send().await?;
    expect_status(&list, 200)?;
    let models: ModelList = list.json().await?;
    let listed = models
        .models
        .iter()
        .any(|model| model.namespace == ctx.handle && model.name == MODEL);
    if listed {
        bail!("the anonymous listing shows {}/{MODEL}", ctx.handle);
    }
    Ok(Outcome::Passed(None))
}

/// Step 16: the browser uploader's assets are served. Skipped when neither is present, which is
/// the case for a server built before the uploader existed.
pub(crate) async fn card_page(ctx: &mut Context) -> StepResult {
    let wasm = ctx
        .http
        .get(ctx.url("/static/uploader.wasm"))
        .bearer_auth(&ctx.token)
        .send()
        .await?;
    let js = ctx
        .http
        .get(ctx.url("/static/uploader.js"))
        .bearer_auth(&ctx.token)
        .send()
        .await?;
    if wasm.status() == StatusCode::NOT_FOUND && js.status() == StatusCode::NOT_FOUND {
        return Ok(Outcome::Skipped(
            "this server has no browser uploader".to_owned(),
        ));
    }
    expect_status(&wasm, 200)?;
    expect_content_type(&wasm, "application/wasm")?;
    expect_status(&js, 200)?;
    Ok(Outcome::Passed(None))
}

/// Convert a client error into the reason a step reports.
pub(crate) fn client_error(err: ClientError) -> anyhow::Error {
    anyhow!(output::explain(err))
}

/// The commit message of a push in this run: it names the run id and the label.
pub(crate) fn message(ctx: &Context, label: &str) -> String {
    format!("smoke run {} {label}", ctx.run_id)
}

fn push_options(ctx: &Context, label: &str) -> PushOptions {
    PushOptions {
        branch: BRANCH.to_owned(),
        message: message(ctx, label),
        ..PushOptions::default()
    }
}

/// Commit the source directory to `main` with the message for `label`.
async fn commit_source(ctx: &Context, label: &str) -> Result<PushReport> {
    let options = push_options(ctx, label);
    ctx.client
        .push(&ctx.handle, MODEL, &ctx.source(), &options)
        .await
        .map_err(client_error)
}

/// Pull `main` into `dest` with default options.
async fn pull_main(ctx: &Context, dest: &Path) -> Result<PullReport> {
    ctx.client
        .pull(&ctx.handle, MODEL, BRANCH, dest, &PullOptions::default())
        .await
        .map_err(client_error)
}

fn check_pulled_revision(ctx: &Context, revision: Digest) -> Result<()> {
    if Some(revision) != ctx.first_revision {
        bail!("the pulled revision is not the one the first push made");
    }
    Ok(())
}

/// Download one span of the large file and compare it with the same bytes of the source.
async fn fetch_span(ctx: &Context, source: &Path, start: u64, end: u64) -> Result<()> {
    let bytes = ctx
        .client
        .download_range(&ctx.handle, MODEL, BRANCH, support::LARGE, start, end)
        .await
        .map_err(client_error)?;
    if !support::matches_at(source, start, &bytes)? {
        bail!("the bytes {start}-{end} differ from the source");
    }
    Ok(())
}

/// The two newest commits of `main`, newest first, must carry the two messages in that order.
async fn check_history(ctx: &Context, newest: &str, older: &str) -> Result<()> {
    let history = ctx
        .client
        .commits(&ctx.handle, MODEL, BRANCH, None, 10)
        .await
        .map_err(client_error)?;
    let messages: Vec<&str> = history
        .commits
        .iter()
        .take(2)
        .map(|commit| commit.message.as_str())
        .collect();
    if messages != [newest, older] {
        bail!("the history begins {messages:?}, expected the new commit and then the first");
    }
    Ok(())
}

/// `run.json` was last changed by the new commit and `small.txt` by the first one.
async fn check_last_changes(ctx: &Context, newest: &str, older: &str) -> Result<()> {
    let tree = ctx
        .client
        .tree(&ctx.handle, MODEL, BRANCH)
        .await
        .map_err(client_error)?;
    expect_last_commit(&tree, support::RUN, newest)?;
    expect_last_commit(&tree, support::SMALL, older)
}

pub(crate) fn expect_last_commit(tree: &TreeResponse, path: &str, message: &str) -> Result<()> {
    let found = tree
        .entries
        .iter()
        .find(|entry| entry.path == path)
        .and_then(|entry| entry.last_commit.as_ref())
        .map(|commit| commit.message.as_str());
    if found != Some(message) {
        bail!("{path} was last changed by {found:?}, expected {message:?}");
    }
    Ok(())
}

/// Fail unless the answer has exactly `want` as its status.
pub(crate) fn expect_status(answer: &Response, want: u16) -> Result<()> {
    let got = answer.status().as_u16();
    if got != want {
        bail!("the server answered {got}, expected {want}");
    }
    Ok(())
}

/// Fail unless the answer's media type, without parameters, is `want`.
fn expect_content_type(answer: &Response, want: &str) -> Result<()> {
    let got = answer
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .unwrap_or_default();
    if got != want {
        bail!("the content type is {got:?}, expected {want:?}");
    }
    Ok(())
}
