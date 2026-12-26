// SPDX-License-Identifier: Apache-2.0
//! The maintenance pages of the administration: the forms that start a garbage collection or an
//! integrity check, the list of runs, and the report of one run. The pages are pure functions
//! over the wire types of `kipu_core::wire_jobs`; they never reach a store or a backend.

use kipu_core::urls;
use kipu_core::wire_jobs::{
    FileTotals, FsckProblem, FsckReport, FsckStorage, GcReport, GcStorage, JobInfo, JobReport,
    JobRequest,
};
use maud::{html, Markup};

use crate::admin::{admin_page, plural, AdminTab};
use crate::components::{
    banner, blank_slate, box_panel, checkbox_field, hidden_input, select_field, submit_button,
    BannerKind, ButtonVariant, CheckboxField, SelectField,
};
use crate::dates::human_date;
use crate::icons;
use crate::layout::Viewer;
use crate::models::human_size;

#[path = "job_move.rs"]
mod job_move;

#[cfg(test)]
#[path = "jobs_tests.rs"]
mod jobs_tests;

/// What the Maintenance tab shows: the runs, the configured backends and the grace period.
#[derive(Debug, Clone, Copy)]
pub struct JobsView<'a> {
    /// The most recent runs, newest first.
    pub jobs: &'a [JobInfo],
    /// Names of the configured storage backends, in name order.
    pub storages: &'a [&'a str],
    /// Days a file must have been unused before a collection may remove it.
    pub grace_days: i64,
    /// Whether the daily run removes what is due on its own.
    pub automatic: bool,
    /// CSRF value for the forms that start a run.
    pub csrf: &'a str,
    /// Fixed sentence shown when the last start was refused.
    pub error: Option<&'a str>,
}

/// The Maintenance tab: the garbage collection panels, the integrity check and the runs.
#[must_use]
pub fn jobs_page(viewer: &Viewer<'_>, view: &JobsView<'_>) -> Markup {
    let body = html! {
        @if let Some(error) = view.error {
            (banner(BannerKind::Critical, error))
        }
        (box_panel("Unused files", &look_panel(view)))
        (box_panel("Remove unused files", &remove_panel(view)))
        (box_panel("Integrity check", &fsck_panel(view)))
        (box_panel("Runs", &runs(view.jobs)))
    };
    admin_page(viewer, AdminTab::Jobs, "Maintenance", &body)
}

/// One run: its facts, a notice while it runs or when it was interrupted, and its report.
#[must_use]
pub fn job_page(viewer: &Viewer<'_>, job: &JobInfo) -> Markup {
    let body = html! {
        p { a href="/admin/jobs" { "All runs" } }
        (box_panel(&format!("Run {}", job.id), &job_facts(job)))
        (job_notice(job))
        @if let Some(progress) = &job.progress {
            (job_move::progress_panel(progress))
        }
        (job_report(job))
    };
    admin_page(viewer, AdminTab::Jobs, &format!("Run {}", job.id), &body)
}

/// The panel that only looks: it lists what is unused and changes nothing.
fn look_panel(view: &JobsView<'_>) -> Markup {
    html! {
        p { "Finds the files that no revision uses, and how much they hold. Nothing is changed." }
        p class="muted" { "A file is due once no revision has used it for " (days(view.grace_days)) "." }
        form method="post" action="/admin/jobs" {
            (hidden_input("csrf", view.csrf))
            (hidden_input("kind", "gc"))
            div class="form-actions" {
                (submit_button(ButtonVariant::Default, "Look for unused files"))
            }
        }
    }
}

/// The danger panel: it says in words what the button does and what it keeps.
fn remove_panel(view: &JobsView<'_>) -> Markup {
    let scope = if view.storages.len() > 1 {
        "every storage backend"
    } else {
        "the storage backend"
    };
    html! {
        p {
            "Deletes every file that has been unused for longer than " (days(view.grace_days))
            " from " (scope) ". Files still inside that period are kept, and so is any file that a "
            "revision uses again before the run reaches it. Deleted files cannot be restored."
        }
        p class="muted" { (daily_text(view.automatic)) }
        form method="post" action="/admin/jobs" {
            (hidden_input("csrf", view.csrf))
            (hidden_input("kind", "gc"))
            (hidden_input("confirm", "1"))
            div class="form-actions" {
                (submit_button(ButtonVariant::Danger, "Remove unused files"))
            }
        }
    }
}

/// Whether the daily run removes files on its own.
fn daily_text(automatic: bool) -> &'static str {
    if automatic {
        "The daily run removes what is due on its own."
    } else {
        "The daily run does not remove files. Only a confirmed run does."
    }
}

/// The integrity check form. The backend select appears only when there is more than one.
fn fsck_panel(view: &JobsView<'_>) -> Markup {
    let options = storage_options(view.storages);
    html! {
        p { "Reads every stored file and compares it with the digest the database has for it. Nothing is changed." }
        form method="post" action="/admin/jobs" {
            (hidden_input("csrf", view.csrf))
            (hidden_input("kind", "fsck"))
            @if view.storages.len() > 1 {
                (select_field(&SelectField {
                    id: "storage",
                    label: "Storage",
                    name: "storage",
                    options: &options,
                    selected: None,
                    hint: Some("Check one backend, or all of them."),
                    error: None,
                }))
            }
            (checkbox_field(&CheckboxField {
                id: "quick",
                label: "Quick check",
                name: "quick",
                checked: false,
                hint: Some("Compares names and sizes only, without reading the files."),
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Default, "Check integrity"))
            }
        }
    }
}

/// `(value, label)` choices of the backend select: all of them first, then each name.
fn storage_options<'a>(storages: &[&'a str]) -> Vec<(&'a str, &'a str)> {
    let mut options = vec![("", "All storage")];
    options.extend(storages.iter().map(|name| (*name, *name)));
    options
}

/// The table of runs, or a blank slate when there are none.
fn runs(jobs: &[JobInfo]) -> Markup {
    if jobs.is_empty() {
        blank_slate(
            &icons::info(),
            "No runs yet",
            "Look for unused files or check integrity to start the first run.",
            &html! {},
        )
    } else {
        runs_table(jobs)
    }
}

/// The runs in a scrollable wrapper that can take keyboard focus.
fn runs_table(jobs: &[JobInfo]) -> Markup {
    html! {
        div class="table-wrap table-flush" role="region" aria-label="Runs" tabindex="0" {
            table class="user-table" {
                caption class="visually-hidden" { "Runs" }
                thead {
                    tr {
                        th scope="col" { "Run" }
                        th scope="col" { "Job" }
                        th scope="col" { "State" }
                        th scope="col" { "Started" }
                        th scope="col" { "By" }
                        th scope="col" { "Result" }
                    }
                }
                tbody {
                    @for job in jobs {
                        (run_row(job))
                    }
                }
            }
        }
    }
}

fn run_row(job: &JobInfo) -> Markup {
    html! {
        tr {
            th scope="row" { a href=(run_href(job.id)) { "#" (job.id) } }
            td { (kind_label(&job.request)) }
            td { (state_badge(&job.state)) }
            td { (moment(&job.started_at)) }
            td { (job.started_by) }
            td { (summary(job)) }
        }
    }
}

/// The facts of one run, as a definition list.
fn job_facts(job: &JobInfo) -> Markup {
    html! {
        dl class="token-meta" {
            dt { "Job" }
            dd { (kind_label(&job.request)) }
            dt { "Mode" }
            dd { (mode_text(&job.request)) }
            dt { "State" }
            dd { (state_badge(&job.state)) }
            dt { "Started" }
            dd { (moment(&job.started_at)) " by " (job.started_by) }
            dt { "Finished" }
            dd {
                @if let Some(finished) = &job.finished_at {
                    (moment(finished))
                } @else {
                    "Not finished"
                }
            }
            dt { "Result" }
            dd { (summary(job)) }
        }
    }
}

/// A notice while the run goes on, with a link to look again, or after an interruption.
fn job_notice(job: &JobInfo) -> Markup {
    match job.state.as_str() {
        "running" => html! {
            (banner(BannerKind::Info, "This run is still going. Its report appears when it ends."))
            p { a href=(run_href(job.id)) { "Refresh" } }
        },
        "interrupted" => banner(
            BannerKind::Warning,
            "The server stopped before this run finished, so there is no report.",
        ),
        _ => html! {},
    }
}

fn job_report(job: &JobInfo) -> Markup {
    match &job.report {
        None => html! {},
        Some(JobReport::Error(message)) => banner(BannerKind::Critical, message),
        Some(JobReport::Gc(report)) => gc_report(report),
        Some(JobReport::Fsck(report)) => fsck_report(report),
        Some(JobReport::Move(report)) => job_move::move_report(report),
    }
}

fn gc_report(report: &GcReport) -> Markup {
    let mut tiles = vec![
        ("Grace period", days(report.grace_days)),
        ("Uploads expired", report.uploads_expired.to_string()),
        ("Revisions waiting", report.revisions_waiting.to_string()),
        ("Revisions due", report.revisions_due.to_string()),
    ];
    if report.confirmed {
        tiles.push(("Revisions removed", report.revisions_removed.to_string()));
    }
    html! {
        (stat_grid(&tiles))
        (box_panel("By storage", &gc_table(report)))
        @if !report.confirmed {
            p class="muted" { "Nothing was changed by this run." }
        }
    }
}

pub(crate) fn stat_grid(tiles: &[(&str, String)]) -> Markup {
    html! {
        ul class="stat-grid" {
            @for (label, value) in tiles {
                li class="stat" {
                    span class="stat-label" { (label) }
                    span class="stat-value" { (value) }
                }
            }
        }
    }
}

/// One row per backend. The removed column exists only for a confirmed run.
fn gc_table(report: &GcReport) -> Markup {
    html! {
        div class="table-wrap table-flush" role="region" aria-label="Unused files by storage" tabindex="0" {
            table class="user-table" {
                caption class="visually-hidden" { "Unused files by storage" }
                thead {
                    tr {
                        th scope="col" { "Storage" }
                        th scope="col" { "Waiting" }
                        th scope="col" { "Due" }
                        @if report.confirmed {
                            th scope="col" { "Removed" }
                        }
                        th scope="col" class="num" { "Kept" }
                        th scope="col" class="num" { "Failed" }
                    }
                }
                tbody {
                    @for storage in &report.storages {
                        (gc_row(storage, report.confirmed))
                    }
                }
            }
        }
    }
}

fn gc_row(storage: &GcStorage, confirmed: bool) -> Markup {
    html! {
        tr {
            th scope="row" { (storage.storage) }
            @if let Some(error) = &storage.error {
                td colspan=(if confirmed { 5 } else { 4 }) { (error) }
            } @else {
                td { (totals_text(storage.waiting)) }
                td { (totals_text(storage.due)) }
                @if confirmed {
                    td { (totals_text(storage.removed)) }
                }
                td class="num" { (storage.kept) }
                td class="num" { (storage.failed) }
            }
        }
    }
}

fn fsck_report(report: &FsckReport) -> Markup {
    let verdict = if report.is_clean() {
        banner(BannerKind::Success, "Nothing is damaged.")
    } else {
        banner(
            BannerKind::Critical,
            "Some files are damaged or could not be checked.",
        )
    };
    let scan = if report.quick {
        "Quick check: names and sizes only. The files were not read."
    } else {
        "Every file was read and hashed."
    };
    html! {
        (verdict)
        p class="muted" { (scan) " Untracked files are on a backend but no model lists them. They are not damage." }
        (box_panel("By storage", &fsck_table(report)))
        @for storage in &report.storages {
            @if !storage.problems.is_empty() {
                (problem_panel(storage))
            }
        }
    }
}

/// One row per backend with its counters. A backend that could not be checked shows its reason.
fn fsck_table(report: &FsckReport) -> Markup {
    html! {
        div class="table-wrap table-flush" role="region" aria-label="Integrity check by storage" tabindex="0" {
            table class="user-table" {
                caption class="visually-hidden" { "Integrity check by storage" }
                thead {
                    tr {
                        th scope="col" { "Storage" }
                        th scope="col" class="num" { "Checked" }
                        th scope="col" class="num" { "Missing" }
                        th scope="col" class="num" { "Wrong size" }
                        th scope="col" class="num" { "Corrupt" }
                        th scope="col" class="num" { "Unreadable" }
                        th scope="col" class="num" { "Untracked" }
                    }
                }
                tbody {
                    @for storage in &report.storages {
                        (fsck_row(storage))
                    }
                }
            }
        }
    }
}

fn fsck_row(storage: &FsckStorage) -> Markup {
    html! {
        tr {
            th scope="row" { (storage.storage) }
            @if let Some(error) = &storage.error {
                td colspan="6" { (error) }
            } @else {
                td class="num" { (totals_text(storage.checked)) }
                td class="num" { (storage.missing) }
                td class="num" { (storage.wrong_size) }
                td class="num" { (storage.corrupt) }
                td class="num" { (storage.unreadable) }
                td class="num" { (storage.untracked) }
            }
        }
    }
}

/// The damaged files of one backend, with the models that list each of them.
fn problem_panel(storage: &FsckStorage) -> Markup {
    let body = html! {
        div class="table-wrap table-flush" role="region" aria-label="Damaged files" tabindex="0" {
            table class="user-table" {
                caption class="visually-hidden" { "Damaged files" }
                thead {
                    tr {
                        th scope="col" { "Problem" }
                        th scope="col" { "BLAKE3" }
                        th scope="col" { "Models" }
                    }
                }
                tbody {
                    @for problem in &storage.problems {
                        (problem_row(problem))
                    }
                }
            }
        }
        @if storage.omitted > 0 {
            p class="muted" {
                (storage.omitted) " more damaged " (plural(storage.omitted, "file", "files")) " not listed."
            }
        }
    };
    box_panel(&format!("Damaged files on {}", storage.storage), &body)
}

fn problem_row(problem: &FsckProblem) -> Markup {
    html! {
        tr {
            th scope="row" { (problem_label(&problem.kind)) }
            td class="mono" { (problem.blake3) }
            td {
                @for (index, model) in problem.models.iter().enumerate() {
                    @if index > 0 {
                        ", "
                    }
                    a href=(model_href(model)) { (model) }
                }
            }
        }
    }
}

fn state_badge(state: &str) -> Markup {
    let (icon, text) = match state {
        "running" => (icons::info(), "Running"),
        "succeeded" => (icons::check(), "Succeeded"),
        "failed" => (icons::x(), "Failed"),
        "interrupted" => (icons::warning(), "Interrupted"),
        _ => (icons::info(), state),
    };
    html! {
        span class="badge" {
            (icon)
            span { (text) }
        }
    }
}

/// Date and time of an RFC 3339 UTC timestamp, with the full value kept in a `<time>` element.
fn moment(timestamp: &str) -> Markup {
    html! {
        time datetime=(timestamp) title=(timestamp) {
            (human_date(timestamp)) " " (clock(timestamp)) " UTC"
        }
    }
}

/// The `HH:MM` part of a timestamp, or nothing when the text is too short.
fn clock(timestamp: &str) -> &str {
    timestamp.get(11..16).unwrap_or_default()
}

fn kind_label(request: &JobRequest) -> &'static str {
    match (request.kind.as_str(), request.confirm) {
        ("gc", true) => "Remove unused files",
        ("gc", false) => "Look for unused files",
        ("fsck", _) if request.quick => "Quick integrity check",
        ("fsck", _) => "Integrity check",
        ("move", _) => "Move",
        _ => "Unknown job",
    }
}

fn mode_text(request: &JobRequest) -> String {
    match (request.kind.as_str(), request.confirm, request.quick) {
        ("gc", true, _) => "Removes what is due".to_owned(),
        ("gc", false, _) => "Looks only. Nothing is changed.".to_owned(),
        ("move", _, _) => job_move::move_mode_text(request),
        (_, _, true) => "Compares names and sizes only".to_owned(),
        _ => match &request.storage {
            Some(name) => format!("Reads every file on {name}"),
            None => "Reads every file on every backend".to_owned(),
        },
    }
}

/// One line that says what a run found or did.
fn summary(job: &JobInfo) -> String {
    match &job.report {
        Some(JobReport::Gc(report)) => gc_summary(report),
        Some(JobReport::Fsck(report)) => fsck_summary(report),
        Some(JobReport::Move(report)) => job_move::move_summary(report),
        Some(JobReport::Error(message)) => message.clone(),
        None if job.state == "running" => "In progress".to_owned(),
        None => "No report".to_owned(),
    }
}

fn gc_summary(report: &GcReport) -> String {
    let unavailable = report.storages.iter().filter(|s| s.error.is_some()).count();
    let text = if report.confirmed {
        let removed = sum_totals(report.storages.iter().map(|s| s.removed));
        format!("Removed {}", totals_text(removed))
    } else {
        let due = sum_totals(report.storages.iter().map(|s| s.due));
        format!("{} due. Nothing was changed.", totals_text(due))
    };
    format!("{text}{}", unavailable_text(unavailable))
}

fn fsck_summary(report: &FsckReport) -> String {
    let checked = sum_totals(report.storages.iter().map(|s| s.checked)).files;
    let damaged: u64 = report.storages.iter().map(damaged_count).sum();
    let unavailable = report.storages.iter().filter(|s| s.error.is_some()).count();
    format!(
        "Checked {}, {damaged} damaged{}",
        files_text(checked),
        unavailable_text(unavailable)
    )
}

fn damaged_count(storage: &FsckStorage) -> u64 {
    storage.missing + storage.wrong_size + storage.corrupt + storage.unreadable
}

pub(crate) fn sum_totals(totals: impl Iterator<Item = FileTotals>) -> FileTotals {
    totals.fold(FileTotals::default(), |mut sum, next| {
        sum.files += next.files;
        sum.bytes += next.bytes;
        sum
    })
}

/// `12 files, 3.4 GB`.
pub(crate) fn totals_text(totals: FileTotals) -> String {
    format!("{}, {}", files_text(totals.files), human_size(totals.bytes))
}

pub(crate) fn files_text(count: u64) -> String {
    format!("{count} {}", plural(count, "file", "files"))
}

fn unavailable_text(count: usize) -> String {
    if count == 0 {
        String::new()
    } else {
        format!(" ({count} unavailable)")
    }
}

/// `1 day` or `N days`.
fn days(count: i64) -> String {
    if count == 1 {
        "1 day".to_owned()
    } else {
        format!("{count} days")
    }
}

fn problem_label(kind: &str) -> &str {
    match kind {
        "missing" => "Missing",
        "wrong_size" => "Wrong size",
        "corrupt" => "Corrupt",
        "unreadable" => "Unreadable",
        other => other,
    }
}

/// Path of a run's page.
fn run_href(id: u64) -> String {
    format!("/admin/jobs/{id}")
}

/// Path of a model's page from its `namespace/name` text.
fn model_href(full_name: &str) -> String {
    full_name.split_once('/').map_or_else(
        || "/".to_owned(),
        |(namespace, name)| urls::model_path(namespace, name),
    )
}
