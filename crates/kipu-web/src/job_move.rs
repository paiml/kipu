// SPDX-License-Identifier: Apache-2.0
//! The parts of the maintenance pages that describe a move of a model to another storage backend:
//! its line in the runs table, its progress while it runs, and its report once it ends.

use kipu_core::wire_jobs::{FileTotals, JobProgress, JobRequest, MoveReport};
use maud::{html, Markup};

use crate::components::{banner, BannerKind};
use crate::jobs::{files_text, stat_grid, sum_totals, totals_text};
use crate::models::human_size;

/// What the mode column says about a move: the model and the backend it goes to.
pub(crate) fn move_mode_text(request: &JobRequest) -> String {
    format!(
        "Moves {} to {}",
        request.model.as_deref().unwrap_or("a model"),
        request.to.as_deref().unwrap_or("another backend"),
    )
}

/// One line that says what a move did: where the model went, or that it stayed where it was.
/// The file count is every file of the model, copied now or already present on the new backend.
pub(crate) fn move_summary(report: &MoveReport) -> String {
    match report.error {
        Some(_) => format!("{} stays on {}", report.model, report.from),
        None => {
            format!(
                "Moved {} to {}, {}",
                report.model,
                report.to,
                totals_text(moved_totals(report))
            )
        }
    }
}

/// The progress of a running move: a `<progress>` element with its numbers in words beside it.
/// The maximum is never below one, so an empty move shows an empty bar and no division happens.
pub(crate) fn progress_panel(progress: &JobProgress) -> Markup {
    let max = progress.total.files.max(1);
    let value = progress.done.files.min(max);
    html! {
        div class="job-progress" {
            progress max=(max) value=(value) aria-describedby="job-progress-text" {
                (value) " of " (max) " files"
            }
            p id="job-progress-text" { (progress_text(progress)) }
        }
    }
}

/// `7 of 12 files, 1.2 GB of 3.4 GB`.
pub(crate) fn progress_text(progress: &JobProgress) -> String {
    format!(
        "{} of {} files, {} of {}",
        progress.done.files,
        progress.total.files,
        human_size(progress.done.bytes),
        human_size(progress.total.bytes),
    )
}

/// The report of a finished move. A move that stayed says why and that the model still works on
/// its old backend. A complete move names the new backend and leaves the old files to collection.
pub(crate) fn move_report(report: &MoveReport) -> Markup {
    if let Some(message) = &report.error {
        stayed_report(report, message)
    } else {
        complete_report(report)
    }
}

fn stayed_report(report: &MoveReport, message: &str) -> Markup {
    html! {
        (banner(BannerKind::Critical, message))
        p class="muted" {
            "The model stays on " (report.from) " and keeps working there."
        }
    }
}

fn complete_report(report: &MoveReport) -> Markup {
    let tiles = [
        ("Copied", totals_text(report.copied)),
        ("Already on the new backend", totals_text(report.present)),
        ("Files of the model", files_text(moved_totals(report).files)),
    ];
    html! {
        (banner(BannerKind::Success, &format!("{} moved to {}.", report.model, report.to)))
        (stat_grid(&tiles))
        p class="muted" {
            "The old files on " (report.from) " were not removed. Garbage collection "
            "removes them later."
        }
    }
}

/// Every file of the model: the copied ones and the ones that were already on the new backend.
fn moved_totals(report: &MoveReport) -> FileTotals {
    sum_totals([report.copied, report.present].into_iter())
}
