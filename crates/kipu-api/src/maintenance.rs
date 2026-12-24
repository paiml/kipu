// SPDX-License-Identifier: Apache-2.0
//! Running the maintenance jobs: starting one in the background, recording how it ended, and the
//! daily garbage collection. At most one job runs at a time.

use std::time::Duration;

use kipu_core::timestamp;
use kipu_core::wire_jobs::{FsckReport, GcReport, JobInfo, JobReport, JobRequest, MoveReport};
use kipu_meta::{Job, JobKind, JobState, MetaError};
use serde_json::json;

use crate::session::plus_seconds;
use crate::settings::audit;
use crate::state::AppState;
use crate::{fsck, gc, moves};

/// Who starts the daily run.
const SYSTEM: &str = "system";
/// How often the server looks whether the daily run is due.
const DAILY_CHECK: Duration = Duration::from_hours(1);
/// Time between two daily runs.
const DAILY_SECONDS: i64 = 24 * 60 * 60;
/// The audit event written when retention removes audit events.
const AUDIT_EXPIRE: &str = "audit.expire";
/// What the report of a job says when the database failed under it.
const STORE_FAILED: &str = "The database could not be read or written. See the server log.";
const KIND_DETAIL: &str = "kind must be gc or fsck.";
const GC_OPTIONS_DETAIL: &str = "storage and quick are options of fsck.";
const FSCK_OPTIONS_DETAIL: &str = "confirm is an option of gc.";
const STORAGE_DETAIL: &str = "storage names a backend that this server does not have.";
const MOVE_REQUIRED_DETAIL: &str = "move needs model and to.";
const MODEL_DETAIL: &str = "model must be namespace/name.";
const MOVE_ONLY_DETAIL: &str = "model and to are options of move.";
const MOVE_OPTIONS_DETAIL: &str = "move takes only model and to.";

/// Why a job was not started.
#[derive(Debug)]
pub(crate) enum StartError {
    /// Another job is still running.
    Busy,
    /// The request does not make sense; the sentence says why.
    Invalid(&'static str),
    /// The store failed.
    Store(MetaError),
}

impl From<MetaError> for StartError {
    fn from(err: MetaError) -> Self {
        Self::Store(err)
    }
}

/// Check `request`, record the run and start it in the background. `started_by` is the handle of
/// an administrator, or `system`.
pub(crate) async fn start(
    state: &AppState,
    request: &JobRequest,
    started_by: &str,
) -> Result<JobInfo, StartError> {
    let kind = checked_kind(state, request)?;
    let options = json!(request).to_string();
    let now = timestamp::now_rfc3339();
    let id = state
        .meta
        .start_job(kind, &options, started_by, &now)
        .await?
        .ok_or(StartError::Busy)?;
    let info = JobInfo {
        id,
        state: JobState::Running.as_str().to_owned(),
        request: request.clone(),
        started_by: started_by.to_owned(),
        started_at: now,
        finished_at: None,
        report: None,
        progress: None,
    };
    tokio::spawn(run_to_end(state.clone(), kind, info.clone()));
    Ok(info)
}

fn checked_kind(state: &AppState, request: &JobRequest) -> Result<JobKind, StartError> {
    let kind: JobKind = request
        .kind
        .parse()
        .map_err(|_| StartError::Invalid(KIND_DETAIL))?;
    if let Some(detail) = foreign_option(kind, request) {
        return Err(StartError::Invalid(detail));
    }
    if let Some(name) = &request.storage {
        if state.blobs.get(name).is_none() {
            return Err(StartError::Invalid(STORAGE_DETAIL));
        }
    }
    if kind == JobKind::Move {
        checked_move(state, request)?;
    }
    Ok(kind)
}

/// A move needs a model and a configured backend to move it to.
fn checked_move(state: &AppState, request: &JobRequest) -> Result<(), StartError> {
    let (Some(model), Some(to)) = (&request.model, &request.to) else {
        return Err(StartError::Invalid(MOVE_REQUIRED_DETAIL));
    };
    if moves::split_model(model).is_none() {
        return Err(StartError::Invalid(MODEL_DETAIL));
    }
    if state.blobs.get(to).is_none() {
        return Err(StartError::Invalid(STORAGE_DETAIL));
    }
    Ok(())
}

/// What is wrong when the request carries an option that a different kind of job has.
fn foreign_option(kind: JobKind, request: &JobRequest) -> Option<&'static str> {
    let scoped = request.quick || request.storage.is_some();
    let moving = request.model.is_some() || request.to.is_some();
    match kind {
        JobKind::Gc if scoped => Some(GC_OPTIONS_DETAIL),
        JobKind::Fsck if request.confirm => Some(FSCK_OPTIONS_DETAIL),
        JobKind::Move if request.confirm || scoped => Some(MOVE_OPTIONS_DETAIL),
        JobKind::Gc | JobKind::Fsck if moving => Some(MOVE_ONLY_DETAIL),
        _ => None,
    }
}

/// Do the work and record how it ended. The work runs in a task of its own, so that a panic in it
/// still ends the job.
async fn run_to_end(state: AppState, kind: JobKind, info: JobInfo) {
    let worker = state.clone();
    let request = info.request.clone();
    let id = info.id;
    let outcome = tokio::spawn(async move { work(&worker, id, kind, &request).await }).await;
    let report = match outcome {
        Ok(Ok(report)) => report,
        Ok(Err(err)) => {
            tracing::error!(error = %err, job = info.id, "maintenance job failed");
            JobReport::Error(STORE_FAILED.to_owned())
        }
        Err(err) => {
            tracing::error!(error = %err, job = info.id, "maintenance job stopped unexpectedly");
            JobReport::Error("The job stopped unexpectedly. See the server log.".to_owned())
        }
    };
    record_end(&state, &info, &report).await;
}

async fn work(
    state: &AppState,
    id: u64,
    kind: JobKind,
    request: &JobRequest,
) -> Result<JobReport, MetaError> {
    match kind {
        JobKind::Gc => gc::collect(state, request.confirm).await.map(JobReport::Gc),
        JobKind::Fsck => fsck::check(state, request.storage.as_deref(), request.quick)
            .await
            .map(JobReport::Fsck),
        JobKind::Move => moves::run(state, id, request).await.map(JobReport::Move),
    }
}

/// Write the audit event, when something was removed or damage was found, and then the report and
/// the end of the run. In this order a run that shows as ended always has its event, also when the
/// server stops in between.
async fn record_end(state: &AppState, info: &JobInfo, report: &JobReport) {
    write_audit(state, info, report).await;
    let end = end_state(report);
    let text = json!(report).to_string();
    let now = timestamp::now_rfc3339();
    match state.meta.finish_job(info.id, end, &text, &now).await {
        Ok(true) => {}
        Ok(false) => tracing::warn!(job = info.id, "the job was already ended"),
        Err(err) => tracing::error!(error = %err, job = info.id, "ending a job failed"),
    }
}

async fn write_audit(state: &AppState, info: &JobInfo, report: &JobReport) {
    let Some((action, detail)) = audit_event(report) else {
        return;
    };
    let target = format!("job {}", info.id);
    let actor = actor_of(state, &info.started_by).await;
    if let Err(err) = audit(state, &actor, action, target, detail).await {
        tracing::error!(error = %err, job = info.id, "writing the audit event of a job failed");
    }
}

/// The account id of the administrator who started the run, as the audit log names people. The
/// daily run, and a handle that no longer resolves, stay as they are.
async fn actor_of(state: &AppState, started_by: &str) -> String {
    match state.meta.get_account_by_handle(started_by).await {
        Ok(Some(account)) if started_by != SYSTEM => account.id.to_string(),
        _ => started_by.to_owned(),
    }
}

/// A run failed when it could not work at all, or not on one of the backends. Damaged files are a
/// result, not a failure of the check.
fn end_state(report: &JobReport) -> JobState {
    let failed = match report {
        JobReport::Error(_) => true,
        JobReport::Gc(gc) => gc
            .storages
            .iter()
            .any(|s| s.error.is_some() || s.failed > 0),
        JobReport::Fsck(fsck) => fsck.storages.iter().any(|s| s.error.is_some()),
        JobReport::Move(moved) => moved.error.is_some(),
    };
    if failed {
        JobState::Failed
    } else {
        JobState::Succeeded
    }
}

/// The audit event of a finished run: `gc.run` for one that removed something, `fsck.run` for a
/// check that found damage, `model.move` for a model that was moved. Every other run leaves no
/// event.
fn audit_event(report: &JobReport) -> Option<(&'static str, String)> {
    match report {
        JobReport::Gc(gc) if removed_something(gc) => Some(("gc.run", gc_detail(gc))),
        JobReport::Fsck(fsck) if !fsck.is_clean() => Some(("fsck.run", fsck_detail(fsck))),
        JobReport::Move(moved) if moved.error.is_none() => Some(("model.move", move_detail(moved))),
        _ => None,
    }
}

fn removed_something(report: &GcReport) -> bool {
    report.revisions_removed > 0 || report.storages.iter().any(|s| s.removed.files > 0)
}

fn gc_detail(report: &GcReport) -> String {
    let files: u64 = report.storages.iter().map(|s| s.removed.files).sum();
    let bytes: u64 = report.storages.iter().map(|s| s.removed.bytes).sum();
    json!({"revisions": report.revisions_removed, "files": files, "bytes": bytes}).to_string()
}

fn move_detail(moved: &MoveReport) -> String {
    json!({
        "from": moved.from,
        "to": moved.to,
        "files": moved.copied.files + moved.present.files,
        "bytes": moved.copied.bytes + moved.present.bytes,
    })
    .to_string()
}

fn fsck_detail(report: &FsckReport) -> String {
    let total = |count: fn(&kipu_core::wire_jobs::FsckStorage) -> u64| -> u64 {
        report.storages.iter().map(count).sum()
    };
    json!({
        "missing": total(|s| s.missing),
        "wrong_size": total(|s| s.wrong_size),
        "corrupt": total(|s| s.corrupt),
        "unreadable": total(|s| s.unreadable),
    })
    .to_string()
}

/// A stored run as the API and the pages show it. Text that cannot be read back is left out.
pub(crate) fn info_of(job: &Job) -> JobInfo {
    JobInfo {
        id: job.id,
        state: job.state.as_str().to_owned(),
        request: serde_json::from_str(&job.options).unwrap_or_else(|_| JobRequest {
            kind: job.kind.as_str().to_owned(),
            ..JobRequest::default()
        }),
        started_by: job.started_by.clone(),
        started_at: job.started_at.clone(),
        finished_at: job.finished_at.clone(),
        report: job
            .result
            .as_deref()
            .and_then(|text| serde_json::from_str(text).ok()),
        progress: job
            .progress
            .as_deref()
            .and_then(|text| serde_json::from_str(text).ok()),
    }
}

/// What one retention round removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Retired {
    /// Web sessions whose time ran out.
    pub(crate) sessions: u64,
    /// Audit events older than `[retention] audit_days`.
    pub(crate) audit_events: u64,
}

/// Delete what has reached the end of its retention: sessions past their expiry, and, when
/// `audit_days` is set, audit events older than that. When audit events were removed, one
/// `audit.expire` event by `system` records how many. Nothing is deleted when the retention keeps
/// everything.
pub(crate) async fn end_retention(state: &AppState) -> Result<Retired, MetaError> {
    let now = timestamp::now_rfc3339();
    let sessions = state.meta.delete_expired_sessions(&now).await?;
    let audit_events = delete_old_audit(state, &now).await?;
    if audit_events > 0 {
        let detail = json!({"events": audit_events}).to_string();
        audit(
            state,
            SYSTEM,
            AUDIT_EXPIRE,
            "audit_events".to_owned(),
            detail,
        )
        .await?;
    }
    Ok(Retired {
        sessions,
        audit_events,
    })
}

/// Remove the audit events older than the configured audit retention. Zero keeps them all.
async fn delete_old_audit(state: &AppState, now: &str) -> Result<u64, MetaError> {
    let days = state.config.retention.audit_days;
    if days == 0 {
        return Ok(0);
    }
    let Some(cutoff) = plus_seconds(now, -days * DAILY_SECONDS) else {
        return Ok(0);
    };
    state.meta.delete_audit_before(&cutoff).await
}

/// Start a garbage collection whenever the last one is a day old, for as long as the server runs,
/// and end what retention has due in every round. Marking needs regular runs: the grace period
/// counts from the run that first saw something unused. A failure is logged and the loop goes on.
pub(crate) async fn run_daily(state: AppState) {
    loop {
        maintenance_round(&state).await;
        tokio::time::sleep(DAILY_CHECK).await;
    }
}

/// One round of the hourly loop: the daily garbage collection when it is due, and retention.
async fn maintenance_round(state: &AppState) {
    if let Err(err) = start_when_due(state).await {
        tracing::warn!(?err, "the daily garbage collection did not start");
    }
    if let Err(err) = end_retention(state).await {
        tracing::error!(error = %err, "ending retention failed");
    }
}

/// Start the daily run if it is due. False when it is not, or when another job is running.
pub(crate) async fn start_when_due(state: &AppState) -> Result<bool, StartError> {
    let now = timestamp::now_rfc3339();
    let last = state.meta.latest_job(JobKind::Gc).await?;
    let due = last
        .and_then(|job| plus_seconds(&job.started_at, DAILY_SECONDS))
        .is_none_or(|next| next <= now);
    if !due {
        return Ok(false);
    }
    let request = JobRequest {
        kind: JobKind::Gc.as_str().to_owned(),
        confirm: state.config.gc.automatic,
        ..JobRequest::default()
    };
    match start(state, &request, SYSTEM).await {
        Ok(_) => Ok(true),
        Err(StartError::Busy) => Ok(false),
        Err(err) => Err(err),
    }
}
