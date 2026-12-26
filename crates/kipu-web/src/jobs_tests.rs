// SPDX-License-Identifier: Apache-2.0
//! Tests of the maintenance pages.

use kipu_core::wire_jobs::{
    FileTotals, FsckProblem, FsckReport, FsckStorage, GcReport, GcStorage, JobInfo, JobProgress,
    JobReport, JobRequest, MoveReport,
};

use super::*;
use crate::admin::tests::{admin, ESCAPED, PAYLOAD};
use crate::layout::assert_document_rules;
use crate::models::human_size;

/// Reads as `3.4 GB`: the decimal is truncated, so this is just above 3.4 GiB.
const BYTES_3_4_GB: u64 = 3_650_722_202;

fn request(kind: &str, confirm: bool, quick: bool) -> JobRequest {
    JobRequest {
        kind: kind.to_owned(),
        confirm,
        storage: None,
        quick,
        model: None,
        to: None,
    }
}

fn run(id: u64, state: &str, request: JobRequest, report: Option<JobReport>) -> JobInfo {
    let finished_at = (state != "running").then(|| "2026-12-16T11:10:00Z".to_owned());
    JobInfo {
        id,
        state: state.to_owned(),
        request,
        started_by: "ada".to_owned(),
        started_at: "2026-12-16T11:09:08Z".to_owned(),
        finished_at,
        report,
        progress: None,
    }
}

fn gc_removed(files: u64, bytes: u64) -> GcReport {
    GcReport {
        confirmed: true,
        grace_days: 7,
        storages: vec![GcStorage {
            storage: "default".to_owned(),
            removed: FileTotals { files, bytes },
            ..GcStorage::default()
        }],
        ..GcReport::default()
    }
}

fn gc_due_only() -> GcReport {
    GcReport {
        confirmed: false,
        grace_days: 7,
        storages: vec![GcStorage {
            storage: "default".to_owned(),
            waiting: FileTotals {
                files: 4,
                bytes: 10,
            },
            due: FileTotals {
                files: 12,
                bytes: BYTES_3_4_GB,
            },
            ..GcStorage::default()
        }],
        ..GcReport::default()
    }
}

fn view<'a>(jobs: &'a [JobInfo], storages: &'a [&'a str]) -> JobsView<'a> {
    JobsView {
        jobs,
        storages,
        grace_days: 7,
        automatic: false,
        csrf: "csrf-abc",
        error: None,
    }
}

fn page(jobs: &[JobInfo], storages: &[&str]) -> String {
    jobs_page(&admin(), &view(jobs, storages)).into_string()
}

fn job_html(job: &JobInfo) -> String {
    job_page(&admin(), job).into_string()
}

/// The page of a finished integrity check with this report.
fn fsck_html(report: FsckReport) -> String {
    let request = request("fsck", false, false);
    let report = Some(JobReport::Fsck(report));
    job_html(&run(6, "succeeded", request, report))
}

/// Every state a run can be in, with the report it leaves when it has one.
fn one_of_each_state() -> Vec<JobInfo> {
    vec![
        run(1, "running", request("gc", false, false), None),
        run(
            2,
            "succeeded",
            request("gc", true, false),
            Some(JobReport::Gc(gc_removed(12, BYTES_3_4_GB))),
        ),
        run(
            3,
            "failed",
            request("fsck", false, true),
            Some(JobReport::Error("The check could not start.".to_owned())),
        ),
        run(4, "interrupted", request("fsck", false, false), None),
    ]
}

#[test]
fn the_maintenance_tab_is_open_and_the_page_follows_the_shared_rules() {
    let out = page(&[], &["default"]);
    assert_document_rules(&out);
    assert!(out.contains("<title>Maintenance - Administration - Kipu</title>"));
    assert!(out.contains("<a href=\"/admin/jobs\" aria-current=\"page\">"));
}

#[test]
fn every_form_posts_to_the_jobs_route_with_the_csrf_token() {
    let out = page(&[], &["a", "b"]);
    assert_eq!(out.matches("action=\"/admin/jobs\"").count(), 3);
    // The three forms and the log out form of the account menu.
    assert_eq!(out.matches("name=\"csrf\" value=\"csrf-abc\"").count(), 4);
}

#[test]
fn the_look_form_asks_for_no_confirmation_and_only_the_removal_form_confirms() {
    let out = page(&[], &["default"]);
    assert!(out.contains("name=\"kind\" value=\"gc\""));
    assert!(out.contains(">Look for unused files</button>"));
    assert_eq!(out.matches("name=\"confirm\" value=\"1\"").count(), 1);
}

#[test]
fn the_removal_button_is_a_danger_button_and_its_panel_says_what_happens() {
    let out = page(&[], &["default"]);
    assert!(out.contains("btn btn-danger\""));
    assert!(out.contains(">Remove unused files</button>"));
    assert!(out.contains("longer than 7 days from the storage backend."));
    assert!(out.contains("Files still inside that period are kept"));
    assert!(out.contains("Deleted files cannot be restored."));
    let two = page(&[], &["default", "archive"]);
    assert!(two.contains("from every storage backend."));
}

#[test]
fn the_panel_says_whether_the_daily_run_removes() {
    let mut automatic = view(&[], &["default"]);
    automatic.automatic = true;
    let out = jobs_page(&admin(), &automatic).into_string();
    assert!(out.contains("The daily run removes what is due on its own."));
    let manual = page(&[], &["default"]);
    assert!(manual.contains("The daily run does not remove files."));
}

#[test]
fn the_grace_period_reads_in_singular_and_plural() {
    let mut one = view(&[], &["default"]);
    one.grace_days = 1;
    let out = jobs_page(&admin(), &one).into_string();
    assert!(out.contains("no revision has used it for 1 day."));
    assert!(out.contains("longer than 1 day "));
    assert!(!out.contains("1 days"));
    let mut thirty = view(&[], &["default"]);
    thirty.grace_days = 30;
    let out = jobs_page(&admin(), &thirty).into_string();
    assert!(out.contains("for 30 days."));
}

#[test]
fn the_storage_select_appears_only_with_more_than_one_backend() {
    let one = page(&[], &["default"]);
    assert!(!one.contains("<select"));
    assert!(!one.contains("All storage"));
    let two = page(&[], &["default", "archive"]);
    assert!(two.contains("<select class=\"input\" id=\"storage\" name=\"storage\""));
    assert!(two.contains("<option value=\"\">All storage</option>"));
    assert!(two.contains("<option value=\"archive\">archive</option>"));
}

#[test]
fn the_quick_check_is_a_checkbox_with_its_meaning() {
    let out = page(&[], &["default"]);
    assert!(out.contains("name=\"quick\" type=\"checkbox\" value=\"on\""));
    assert!(out.contains("Compares names and sizes only, without reading the files."));
    assert!(out.contains("name=\"kind\" value=\"fsck\""));
}

#[test]
fn every_run_state_shows_a_badge_and_its_kind_in_words() {
    let jobs = one_of_each_state();
    let out = page(&jobs, &["default"]);
    for badge in [
        "<span>Running</span>",
        "<span>Succeeded</span>",
        "<span>Failed</span>",
        "<span>Interrupted</span>",
    ] {
        assert!(out.contains(badge), "{badge}");
    }
    assert!(out.contains("<td>Remove unused files</td>"));
    assert!(out.contains("<td>Quick integrity check</td>"));
    assert!(out.contains("<td>Integrity check</td>"));
    assert!(out.contains("<td>In progress</td>"));
    assert!(out.contains("<td>No report</td>"));
    assert!(out.contains("<td>The check could not start.</td>"));
}

#[test]
fn the_runs_are_linked_and_show_the_start_in_human_form() {
    let jobs = [run(7, "succeeded", request("fsck", false, false), None)];
    let out = page(&jobs, &["default"]);
    assert!(out.contains("<a href=\"/admin/jobs/7\">#7</a>"));
    assert!(out.contains("datetime=\"2026-12-16T11:09:08Z\""));
    assert!(out.contains("16 Dec 2026 11:09 UTC"));
    assert!(out.contains("<td>ada</td>"));
}

#[test]
fn with_no_runs_a_blank_slate_and_no_table() {
    let out = page(&[], &["default"]);
    assert!(out.contains("No runs yet"));
    assert!(!out.contains("<table"));
}

#[test]
fn a_refused_start_shows_its_sentence_as_a_critical_banner() {
    let mut refused = view(&[], &["default"]);
    refused.error = Some("A job is already running.");
    let out = jobs_page(&admin(), &refused).into_string();
    assert!(out.contains("banner-critical"));
    assert!(out.contains("A job is already running."));
}

#[test]
fn a_running_run_says_so_and_offers_a_refresh_link_instead_of_a_report() {
    let job = run(7, "running", request("gc", false, false), None);
    let out = job_html(&job);
    assert!(out.contains("still going"));
    assert!(out.contains("<a href=\"/admin/jobs/7\">Refresh</a>"));
    assert!(out.contains("Not finished"));
    assert!(!out.contains("http-equiv"));
}

#[test]
fn an_interrupted_run_has_no_report_and_says_why() {
    let job = run(4, "interrupted", request("gc", true, false), None);
    let out = job_html(&job);
    assert!(out.contains("stopped before this run finished, so there is no report."));
    assert!(out.contains("banner-warning"));
}

#[test]
fn an_error_report_is_a_critical_banner_with_its_sentence() {
    let job = run(
        3,
        "failed",
        request("gc", true, false),
        Some(JobReport::Error("The store did not answer.".to_owned())),
    );
    let out = job_html(&job);
    assert!(out.contains("banner-critical"));
    assert!(out.contains("The store did not answer."));
}

#[test]
fn a_confirmed_collection_summary_reads_in_plural_and_singular() {
    let plural = [run(
        2,
        "succeeded",
        request("gc", true, false),
        Some(JobReport::Gc(gc_removed(12, BYTES_3_4_GB))),
    )];
    assert!(page(&plural, &["default"]).contains("<td>Removed 12 files, 3.4 GB</td>"));
    let singular = [run(
        2,
        "succeeded",
        request("gc", true, false),
        Some(JobReport::Gc(gc_removed(1, 1))),
    )];
    assert!(page(&singular, &["default"]).contains("<td>Removed 1 file, 1 B</td>"));
    let none = [run(
        2,
        "succeeded",
        request("gc", true, false),
        Some(JobReport::Gc(gc_removed(0, 0))),
    )];
    assert!(page(&none, &["default"]).contains("<td>Removed 0 files, 0 B</td>"));
}

#[test]
fn a_confirmed_run_shows_the_removed_column_and_a_look_does_not() {
    let confirmed = run(
        2,
        "succeeded",
        request("gc", true, false),
        Some(JobReport::Gc(gc_removed(12, BYTES_3_4_GB))),
    );
    let out = job_html(&confirmed);
    assert!(out.contains("<th scope=\"col\">Removed</th>"));
    assert!(out.contains("<td>12 files, 3.4 GB</td>"));
    let looked = run(
        5,
        "succeeded",
        request("gc", false, false),
        Some(JobReport::Gc(gc_due_only())),
    );
    assert!(!job_html(&looked).contains("<th scope=\"col\">Removed</th>"));
}

#[test]
fn a_run_that_only_looked_names_no_removal() {
    let looked = run(
        5,
        "succeeded",
        request("gc", false, false),
        Some(JobReport::Gc(gc_due_only())),
    );
    let out = job_html(&looked);
    // The account menu in the header names deleted models, so only the page body is searched.
    let body = out
        .split("admin-body")
        .nth(1)
        .unwrap_or_default()
        .to_lowercase();
    for word in ["remov", "delet", "purg"] {
        assert!(!body.contains(word), "{word}");
    }
    assert!(out.contains("<dd>Look for unused files</dd>"));
    assert!(out.contains("12 files, 3.4 GB due. Nothing was changed."));
    assert!(out.contains("Looks only. Nothing is changed."));
    assert!(out.contains("Nothing was changed by this run."));
}

#[test]
fn a_collection_report_lists_each_backend_and_its_refusals() {
    let report = GcReport {
        confirmed: true,
        grace_days: 1,
        revisions_due: 2,
        revisions_removed: 2,
        storages: vec![
            GcStorage {
                storage: "archive".to_owned(),
                kept: 3,
                failed: 1,
                ..GcStorage::default()
            },
            GcStorage {
                storage: "down".to_owned(),
                error: Some("The backend could not be listed.".to_owned()),
                ..GcStorage::default()
            },
        ],
        ..GcReport::default()
    };
    let job = run(
        2,
        "succeeded",
        request("gc", true, false),
        Some(JobReport::Gc(report)),
    );
    let out = job_html(&job);
    assert!(out.contains("<th scope=\"row\">archive</th>"));
    assert!(out.contains("<td class=\"num\">3</td>"));
    assert!(out.contains("<td colspan=\"5\">The backend could not be listed.</td>"));
    assert!(out.contains("<span class=\"stat-value\">1 day</span>"));
    assert!(out.contains("Revisions removed"));
}

#[test]
fn an_integrity_check_that_finds_nothing_is_clean_and_lists_no_files() {
    let report = FsckReport {
        quick: false,
        storages: vec![FsckStorage {
            storage: "default".to_owned(),
            checked: FileTotals {
                files: 3,
                bytes: 1024,
            },
            untracked: 2,
            ..FsckStorage::default()
        }],
    };
    let out = fsck_html(report);
    assert!(out.contains("Nothing is damaged."));
    assert!(out.contains("Every file was read and hashed."));
    assert!(out.contains("<td class=\"num\">3 files, 1.0 KB</td>"));
    assert!(!out.contains("Damaged files on"));
    assert!(out.contains("Checked 3 files, 0 damaged"));
}

#[test]
fn damaged_files_link_to_their_models_and_count_what_is_not_listed() {
    let problem = FsckProblem {
        kind: "corrupt".to_owned(),
        blake3: "ab".repeat(32),
        models: vec!["ada/first-model".to_owned(), "grace/second".to_owned()],
    };
    let storage = FsckStorage {
        storage: "default".to_owned(),
        corrupt: 1,
        problems: vec![problem],
        omitted: 2,
        ..FsckStorage::default()
    };
    let report = FsckReport {
        quick: true,
        storages: vec![storage],
    };
    let job = run(
        6,
        "succeeded",
        request("fsck", false, true),
        Some(JobReport::Fsck(report)),
    );
    let out = job_html(&job);
    assert!(out.contains("Some files are damaged or could not be checked."));
    assert!(out.contains("Damaged files on default"));
    assert!(out.contains("<th scope=\"row\">Corrupt</th>"));
    assert!(out.contains(&format!("<td class=\"mono\">{}</td>", "ab".repeat(32))));
    assert!(out.contains("<a href=\"/models/ada/first-model\">ada/first-model</a>"));
    assert!(out.contains("<a href=\"/models/grace/second\">grace/second</a>"));
    assert!(out.contains("2 more damaged files not listed."));
    assert!(out.contains("Quick check: names and sizes only."));
}

#[test]
fn one_damaged_file_left_out_reads_in_singular() {
    let storage = FsckStorage {
        storage: "default".to_owned(),
        missing: 1,
        problems: vec![FsckProblem {
            kind: "missing".to_owned(),
            blake3: "cd".repeat(32),
            models: Vec::new(),
        }],
        omitted: 1,
        ..FsckStorage::default()
    };
    let report = FsckReport {
        quick: false,
        storages: vec![storage],
    };
    let out = fsck_html(report);
    assert!(out.contains("1 more damaged file not listed."));
    assert!(out.contains("<th scope=\"row\">Missing</th>"));
}

#[test]
fn a_backend_that_could_not_be_checked_shows_its_reason_in_the_row() {
    let report = FsckReport {
        quick: false,
        storages: vec![FsckStorage {
            storage: "archive".to_owned(),
            error: Some("The backend did not answer.".to_owned()),
            ..FsckStorage::default()
        }],
    };
    let out = fsck_html(report);
    assert!(out.contains("<td colspan=\"6\">The backend did not answer.</td>"));
    assert!(out.contains("Some files are damaged or could not be checked."));
    assert!(out.contains("1 unavailable"));
}

#[test]
fn the_backend_select_offers_a_check_of_one_backend_by_name() {
    let mut scoped = run(9, "succeeded", request("fsck", false, false), None);
    scoped.request.storage = Some("archive".to_owned());
    let out = job_html(&scoped);
    assert!(out.contains("Reads every file on archive"));
    let all = job_html(&run(10, "succeeded", request("fsck", false, false), None));
    assert!(all.contains("Reads every file on every backend"));
}

#[test]
fn everything_a_person_typed_or_a_backend_said_is_escaped() {
    let gc = GcReport {
        confirmed: true,
        grace_days: 0,
        storages: vec![GcStorage {
            storage: PAYLOAD.to_owned(),
            error: Some(PAYLOAD.to_owned()),
            ..GcStorage::default()
        }],
        ..GcReport::default()
    };
    let fsck = FsckReport {
        quick: false,
        storages: vec![FsckStorage {
            storage: PAYLOAD.to_owned(),
            problems: vec![FsckProblem {
                kind: "corrupt".to_owned(),
                blake3: PAYLOAD.to_owned(),
                models: vec![PAYLOAD.to_owned()],
            }],
            ..FsckStorage::default()
        }],
    };
    let mut scoped = run(
        2,
        "succeeded",
        request("fsck", false, false),
        Some(JobReport::Fsck(fsck)),
    );
    scoped.request.storage = Some(PAYLOAD.to_owned());
    scoped.started_by = PAYLOAD.to_owned();
    let collect = run(
        3,
        "succeeded",
        request("gc", true, false),
        Some(JobReport::Gc(gc)),
    );
    let failed = run(
        4,
        "failed",
        request("gc", true, false),
        Some(JobReport::Error(PAYLOAD.to_owned())),
    );
    for job in [&scoped, &collect, &failed] {
        let out = job_html(job);
        assert!(!out.contains("<script>alert(1)"), "raw payload");
        assert!(out.contains(ESCAPED));
    }
    let listed = page(
        &[scoped.clone(), collect.clone(), failed.clone()],
        &[PAYLOAD],
    );
    assert!(
        !listed.contains("<script>alert(1)"),
        "raw payload in the list"
    );
    assert!(listed.contains(ESCAPED));
}

/// A finished move of `ada/bert` to `archive` with twelve copied files.
fn move_report_complete() -> MoveReport {
    MoveReport {
        model: "ada/bert".to_owned(),
        from: "default".to_owned(),
        to: "archive".to_owned(),
        copied: FileTotals {
            files: 12,
            bytes: BYTES_3_4_GB,
        },
        present: FileTotals::default(),
        error: None,
    }
}

fn move_report_stayed() -> MoveReport {
    MoveReport {
        error: Some("The model could not be copied. It stays where it was.".to_owned()),
        copied: FileTotals {
            files: 3,
            bytes: 10,
        },
        ..move_report_complete()
    }
}

fn move_job(id: u64, state: &str, report: Option<MoveReport>) -> JobInfo {
    let mut request = request("move", false, false);
    request.model = Some("ada/bert".to_owned());
    request.to = Some("archive".to_owned());
    run(id, state, request, report.map(JobReport::Move))
}

fn running_move(done: FileTotals, total: FileTotals) -> JobInfo {
    let mut job = move_job(8, "running", None);
    job.progress = Some(JobProgress { done, total });
    job
}

#[test]
fn a_move_is_labelled_move_and_its_mode_names_the_model_and_backend() {
    let job = move_job(7, "succeeded", Some(move_report_complete()));
    let listed = page(std::slice::from_ref(&job), &[]);
    assert!(
        listed.contains("<td>Move</td>"),
        "kind label in the runs table"
    );
    let out = job_html(&job);
    assert!(out.contains("Moves ada/bert to archive"));
    assert!(out.contains("Moved ada/bert to archive, 12 files, 3.4 GB"));
}

#[test]
fn a_move_that_stayed_says_so_in_the_runs_table() {
    let job = move_job(7, "failed", Some(move_report_stayed()));
    let listed = page(std::slice::from_ref(&job), &[]);
    assert!(listed.contains("ada/bert stays on default"));
}

#[test]
fn a_running_move_shows_its_progress_bar_and_its_numbers_in_words() {
    let done = FileTotals {
        files: 7,
        bytes: 1_288_490_188,
    };
    let total = FileTotals {
        files: 12,
        bytes: BYTES_3_4_GB,
    };
    let out = job_html(&running_move(done, total));
    assert!(out.contains("<progress max=\"12\" value=\"7\""));
    let text = format!(
        "7 of 12 files, {} of {}",
        human_size(done.bytes),
        human_size(total.bytes)
    );
    assert!(out.contains(&text), "progress text in: {out}");
}

#[test]
fn a_move_with_zero_totals_has_an_empty_bar_and_no_division() {
    let out = job_html(&running_move(FileTotals::default(), FileTotals::default()));
    assert!(out.contains("<progress max=\"1\" value=\"0\""));
    assert!(out.contains("0 of 0 files, 0 B of 0 B"));
    assert!(!out.contains("NaN") && !out.contains("Infinity"));
}

#[test]
fn a_move_report_names_the_backend_and_leaves_the_old_files_to_collection() {
    let out = job_html(&move_job(7, "succeeded", Some(move_report_complete())));
    assert!(out.contains("ada/bert moved to archive."));
    assert!(out.contains("Garbage collection removes them later."));
    assert!(out.contains("The old files on default were not removed."));
}

#[test]
fn a_move_that_stayed_is_a_critical_banner_with_its_sentence() {
    let out = job_html(&move_job(7, "failed", Some(move_report_stayed())));
    assert!(out.contains("banner"));
    assert!(out.contains("The model could not be copied. It stays where it was."));
    assert!(out.contains("The model stays on default and keeps working there."));
}

#[test]
fn a_move_names_a_hostile_model_escaped_everywhere() {
    let mut report = move_report_complete();
    report.model = PAYLOAD.to_owned();
    report.to = PAYLOAD.to_owned();
    let mut job = move_job(9, "succeeded", Some(report));
    job.request.model = Some(PAYLOAD.to_owned());
    job.request.to = Some(PAYLOAD.to_owned());
    let out = job_html(&job);
    assert!(!out.contains("<script>alert(1)"), "raw payload");
    assert!(out.contains(ESCAPED));
    let listed = page(std::slice::from_ref(&job), &[]);
    assert!(
        !listed.contains("<script>alert(1)"),
        "raw payload in the list"
    );
}
