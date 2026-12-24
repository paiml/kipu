// SPDX-License-Identifier: Apache-2.0
//! Bodies and output of `kipu gc` and `kipu fsck`. A run is started, then polled until it ends,
//! then its report is printed. The report lines and the exit decision are pure functions, so the
//! tests need no server.

use std::future::Future;
use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{anyhow, Result};
use kipu_client::{Client, ClientError};
use kipu_core::wire_jobs::{
    FileTotals, FsckProblem, FsckReport, FsckStorage, GcReport, GcStorage, JobInfo, JobReport,
    JobRequest, MoveReport,
};

use crate::cli::GlobalArgs;
use crate::cli_jobs::{FsckArgs, GcArgs, MoveArgs};
use crate::commands::{connect, remote_error};
use crate::output::human_bytes;

/// Time between two polls of a run that is still going.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Failed polls of one run that are tried again before the command gives up.
const MAX_POLL_RETRIES: u32 = 5;

/// State of a run that is still going.
const RUNNING: &str = "running";
/// State of a run that finished.
const SUCCEEDED: &str = "succeeded";
/// Shown in place of an empty model list.
const NONE: &str = "-";

/// Last line of a garbage collection that was asked to only look.
pub(crate) const NOTHING_REMOVED: &str =
    "Nothing was removed. Run kipu gc --confirm to remove what is due.";
/// Last line of an integrity check that found nothing wrong.
const CLEAN: &str = "The check is clean.";
/// Last line of an integrity check that found damage or could not check a backend.
const NOT_CLEAN: &str = "The check is not clean.";

/// Reason given when a run failed.
const FAILED_REASON: &str = "the job failed";
/// Reason given when a run was interrupted.
const INTERRUPTED_REASON: &str = "the job was interrupted";
/// Reason given when an integrity check is not clean.
const NOT_CLEAN_REASON: &str = "the integrity check is not clean";
/// Reason given when a move left the model where it was.
const NOT_MOVED_REASON: &str = "the model was not moved";

/// `kipu gc`: start a garbage collection, wait for it and print what it did.
pub(crate) async fn gc(global: &GlobalArgs, args: GcArgs) -> Result<()> {
    let client = connect(global)?;
    run(&client, args.request(), POLL_INTERVAL).await
}

/// `kipu fsck`: start an integrity check, wait for it and print what it found.
pub(crate) async fn fsck(global: &GlobalArgs, args: FsckArgs) -> Result<()> {
    let client = connect(global)?;
    run(&client, args.request(), POLL_INTERVAL).await
}

/// `kipu model move`: start the move, wait for it and print what it did.
pub(crate) async fn move_model(client: &Client, args: MoveArgs) -> Result<()> {
    run(client, args.request(), POLL_INTERVAL).await
}

/// Start the run, poll it every `interval` until it ends, print its report and decide the exit.
async fn run(client: &Client, request: JobRequest, interval: Duration) -> Result<()> {
    let started = client.start_job(&request).await.map_err(remote_error)?;
    eprintln!("started job {}", started.id);
    let id = started.id;
    let show_progress = std::io::stderr().is_terminal();
    let job = wait_for(started, interval, || fetch_job(client, id, show_progress))
        .await
        .map_err(remote_error)?;
    for line in job_lines(&job) {
        println!("{line}");
    }
    verdict(&job).map_err(|reason| anyhow!(reason))
}

/// One poll of a run. When `show_progress` is set, the progress of a running job is printed to
/// standard error.
async fn fetch_job(client: &Client, id: u64, show_progress: bool) -> Result<JobInfo, ClientError> {
    let job = client.job(id).await?;
    if show_progress {
        if let Some(line) = progress_line(&job) {
            eprintln!("{line}");
        }
    }
    Ok(job)
}

/// The progress line of a running job: files and bytes done out of the total.
pub(crate) fn progress_line(job: &JobInfo) -> Option<String> {
    let progress = job.progress?;
    Some(format!(
        "Progress: {} of {} files, {} of {}.",
        progress.done.files,
        progress.total.files,
        human_bytes(progress.done.bytes),
        human_bytes(progress.total.bytes),
    ))
}

/// Poll a run until it is no longer running. The run is fetched again after each `interval`.
pub(crate) async fn wait_for<F, Fut>(
    mut job: JobInfo,
    interval: Duration,
    mut fetch: F,
) -> Result<JobInfo, ClientError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<JobInfo, ClientError>>,
{
    while job.state == RUNNING {
        tokio::time::sleep(interval).await;
        job = fetch_with_retries(&mut fetch, interval).await?;
    }
    Ok(job)
}

/// One poll. A failed poll is tried again, up to `MAX_POLL_RETRIES` times, and then its error is
/// returned.
async fn fetch_with_retries<F, Fut>(
    fetch: &mut F,
    interval: Duration,
) -> Result<JobInfo, ClientError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<JobInfo, ClientError>>,
{
    let mut failures = 0;
    loop {
        match fetch().await {
            Ok(job) => return Ok(job),
            Err(err) if failures < MAX_POLL_RETRIES => {
                failures += 1;
                tracing::warn!(attempt = failures, error = %err, "polling a job failed, trying again");
                tokio::time::sleep(interval).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// The lines printed for a run that ended: its report, then its state when that is not success.
pub(crate) fn job_lines(job: &JobInfo) -> Vec<String> {
    let mut lines = report_lines(job.report.as_ref());
    if job.state != SUCCEEDED {
        lines.push(state_line(job));
    }
    lines
}

/// The lines of a report, or none when the run left no report.
fn report_lines(report: Option<&JobReport>) -> Vec<String> {
    match report {
        Some(JobReport::Gc(report)) => gc_lines(report),
        Some(JobReport::Fsck(report)) => fsck_lines(report),
        Some(JobReport::Move(report)) => move_lines(report),
        Some(JobReport::Error(reason)) => vec![format!("The job could not run: {reason}")],
        None => Vec::new(),
    }
}

/// A line naming a run that did not succeed.
fn state_line(job: &JobInfo) -> String {
    match job.state.as_str() {
        "interrupted" => format!("Job {} was interrupted before it finished.", job.id),
        "failed" => format!("Job {} failed.", job.id),
        other => format!("Job {} ended as {other}.", job.id),
    }
}

/// The exit decision for a run that ended. `Err` carries the fixed reason the command fails with:
/// a failed or interrupted run, or an integrity check that is not clean.
pub(crate) fn verdict(job: &JobInfo) -> Result<(), &'static str> {
    match job.state.as_str() {
        SUCCEEDED => match job.report.as_ref() {
            Some(JobReport::Fsck(report)) if !report.is_clean() => Err(NOT_CLEAN_REASON),
            Some(JobReport::Move(report)) if report.error.is_some() => Err(NOT_MOVED_REASON),
            Some(JobReport::Error(_)) => Err(FAILED_REASON),
            _ => Ok(()),
        },
        "interrupted" => Err(INTERRUPTED_REASON),
        _ => Err(FAILED_REASON),
    }
}

/// The report of a move: the model that moved and its files, or the reason it stayed where it was.
/// A complete move says that the old files are left to garbage collection.
pub(crate) fn move_lines(report: &MoveReport) -> Vec<String> {
    if let Some(reason) = &report.error {
        return vec![
            format!(
                "Model {} was not moved from {}: {reason}",
                report.model, report.from
            ),
            format!("Model {} stays on {}.", report.model, report.from),
        ];
    }
    vec![
        format!(
            "Moved model {} from {} to {}.",
            report.model, report.from, report.to
        ),
        format!(
            "Copied {}, {} were already on {}.",
            totals(report.copied),
            totals(report.present),
            report.to
        ),
        format!(
            "The files on {} are left to garbage collection; they are removed once they are due.",
            report.from
        ),
    ]
}

/// The report of a garbage collection: the totals, one line per backend, and the hint to confirm
/// when something is due and nothing was removed.
pub(crate) fn gc_lines(report: &GcReport) -> Vec<String> {
    let mut lines = vec![
        format!("Grace period: {} days.", report.grace_days),
        format!("Uploads expired: {}.", report.uploads_expired),
        format!(
            "Revisions: {} waiting, {} due, {} removed.",
            report.revisions_waiting, report.revisions_due, report.revisions_removed
        ),
    ];
    lines.extend(report.storages.iter().map(gc_storage_line));
    if !report.confirmed && has_due(report) {
        lines.push(NOTHING_REMOVED.to_owned());
    }
    lines
}

/// One backend of a garbage collection, or the fixed sentence saying it could not be worked on.
fn gc_storage_line(storage: &GcStorage) -> String {
    if let Some(reason) = &storage.error {
        return format!("{}: could not be worked on: {reason}", storage.storage);
    }
    format!(
        "{}: waiting {}, due {}, removed {}, kept {}, failed {}",
        storage.storage,
        totals(storage.waiting),
        totals(storage.due),
        totals(storage.removed),
        storage.kept,
        storage.failed,
    )
}

/// Whether anything is due, in revisions or in files on some backend.
fn has_due(report: &GcReport) -> bool {
    report.revisions_due > 0 || report.storages.iter().any(|storage| storage.due.files > 0)
}

/// The report of an integrity check: the mode, one line per backend, each damaged file, and the
/// verdict.
pub(crate) fn fsck_lines(report: &FsckReport) -> Vec<String> {
    let mode = if report.quick {
        "Quick check: names and sizes only."
    } else {
        "Full check: every file was read and hashed."
    };
    let mut lines = vec![mode.to_owned()];
    lines.extend(report.storages.iter().map(fsck_storage_line));
    lines.extend(report.storages.iter().flat_map(damage_lines));
    lines.push(if report.is_clean() { CLEAN } else { NOT_CLEAN }.to_owned());
    lines
}

/// One backend of an integrity check, or the fixed sentence saying it could not be checked.
fn fsck_storage_line(storage: &FsckStorage) -> String {
    if let Some(reason) = &storage.error {
        return format!("{}: could not be checked: {reason}", storage.storage);
    }
    format!(
        "{}: checked {}, missing {}, wrong size {}, corrupt {}, unreadable {}, untracked {}",
        storage.storage,
        totals(storage.checked),
        storage.missing,
        storage.wrong_size,
        storage.corrupt,
        storage.unreadable,
        storage.untracked,
    )
}

/// The damaged files of one backend, then a line counting those that were not listed.
fn damage_lines(storage: &FsckStorage) -> Vec<String> {
    let mut lines: Vec<String> = storage
        .problems
        .iter()
        .map(|problem| damage_line(&storage.storage, problem))
        .collect();
    if storage.omitted > 0 {
        lines.push(format!(
            "{}: {} more damaged files not listed.",
            storage.storage, storage.omitted
        ));
    }
    lines
}

/// One damaged file: its backend, its problem, its digest and the models that list it.
fn damage_line(storage: &str, problem: &FsckProblem) -> String {
    let models = if problem.models.is_empty() {
        NONE.to_owned()
    } else {
        problem.models.join(", ")
    };
    format!(
        "{storage}: {} {} models: {models}",
        problem.kind, problem.blake3
    )
}

/// A count of files with their size, such as `2 files (1.5 MiB)`.
fn totals(totals: FileTotals) -> String {
    format!("{} files ({})", totals.files, human_bytes(totals.bytes))
}
