// SPDX-License-Identifier: Apache-2.0
//! Tests for `kipu gc` and `kipu fsck`: the argument grammar, the report lines, the exit decision
//! and the polling loop. The polling runs against scripted answers, so no server is needed.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::time::Duration;

use clap::Parser;
use kipu_client::ClientError;
use kipu_core::wire_jobs::{
    FileTotals, FsckProblem, FsckReport, FsckStorage, GcReport, GcStorage, JobInfo, JobProgress,
    JobReport, JobRequest, MoveReport,
};

use crate::cli::{Cli, Command, ModelCommand, RemoteCommand};
use crate::cli_jobs::{FsckArgs, GcArgs, MoveArgs};
use crate::commands_jobs::{
    fsck_lines, gc_lines, job_lines, move_lines, progress_line, verdict, wait_for, NOTHING_REMOVED,
    POLL_INTERVAL,
};

/// A 64-digit BLAKE3 digest for the damaged files.
const DIGEST: &str = "abababababababababababababababababababababababababababababababab";
/// Reason of a failed integrity check, as `verdict` words it.
const NOT_CLEAN_REASON: &str = "the integrity check is not clean";

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
}

fn gc_args(args: &[&str]) -> GcArgs {
    match parse(args).expect("parse").command {
        Command::Gc(args) => args,
        other => panic!("expected kipu gc, got {other:?}"),
    }
}

fn fsck_args(args: &[&str]) -> FsckArgs {
    match parse(args).expect("parse").command {
        Command::Fsck(args) => args,
        other => panic!("expected kipu fsck, got {other:?}"),
    }
}

fn job(state: &str, report: Option<JobReport>) -> JobInfo {
    JobInfo {
        id: 7,
        state: state.to_owned(),
        request: JobRequest {
            kind: "gc".to_owned(),
            ..JobRequest::default()
        },
        started_by: "alice".to_owned(),
        started_at: "2026-12-23T10:00:00Z".to_owned(),
        finished_at: None,
        report,
        progress: None,
    }
}

fn gc_storage(name: &str) -> GcStorage {
    GcStorage {
        storage: name.to_owned(),
        waiting: FileTotals {
            files: 2,
            bytes: 2048,
        },
        due: FileTotals {
            files: 1,
            bytes: 1536,
        },
        removed: FileTotals::default(),
        ..GcStorage::default()
    }
}

fn gc_report(confirmed: bool, storages: Vec<GcStorage>) -> GcReport {
    GcReport {
        confirmed,
        grace_days: 14,
        uploads_expired: 1,
        revisions_waiting: 3,
        revisions_due: 0,
        revisions_removed: 0,
        storages,
    }
}

fn fsck_storage(name: &str) -> FsckStorage {
    FsckStorage {
        storage: name.to_owned(),
        checked: FileTotals {
            files: 3,
            bytes: 3072,
        },
        untracked: 0,
        ..FsckStorage::default()
    }
}

fn damaged_storage() -> FsckStorage {
    FsckStorage {
        corrupt: 1,
        problems: vec![FsckProblem {
            kind: "corrupt".to_owned(),
            blake3: DIGEST.to_owned(),
            models: vec!["ada/bert".to_owned(), "ada/cat".to_owned()],
        }],
        ..fsck_storage("main")
    }
}

fn fsck_report(storages: Vec<FsckStorage>) -> FsckReport {
    FsckReport {
        quick: false,
        storages,
    }
}

fn has(lines: &[String], text: &str) -> bool {
    lines.iter().any(|line| line == text)
}

fn last(lines: &[String]) -> &str {
    lines.last().map_or("", String::as_str)
}

/// A scripted answer: a run in some state, or a failed poll.
type Answer = Result<JobInfo, ClientError>;

fn poll_failure() -> Answer {
    Err(ClientError::Problem {
        status: 503,
        slug: "unavailable".to_owned(),
        detail: "try again later".to_owned(),
        request_id: String::new(),
    })
}

/// Poll `start` against `answers`, each answer given once and in order. Returns the result and
/// how many answers were left unused.
async fn poll(start: JobInfo, answers: Vec<Answer>) -> (Result<JobInfo, ClientError>, usize) {
    let queue = RefCell::new(VecDeque::from(answers));
    let result = wait_for(start, Duration::ZERO, || {
        let next = queue.borrow_mut().pop_front();
        std::future::ready(next.expect("the test scripted one answer per poll"))
    })
    .await;
    let left = queue.borrow().len();
    (result, left)
}

#[test]
fn gc_takes_confirm_and_nothing_else() {
    assert!(!gc_args(&["gc"]).confirm);
    assert!(gc_args(&["gc", "--confirm"]).confirm);
    assert!(parse(&["gc", "--quick"]).is_err());
    assert!(parse(&["gc", "main"]).is_err());
}

#[test]
fn fsck_takes_a_storage_and_quick() {
    let plain = fsck_args(&["fsck"]);
    assert_eq!(plain.storage, None);
    assert!(!plain.quick);
    let chosen = fsck_args(&["fsck", "--storage", "s3", "--quick"]);
    assert_eq!(chosen.storage.as_deref(), Some("s3"));
    assert!(chosen.quick);
    assert!(parse(&["fsck", "--confirm"]).is_err());
    assert!(parse(&["fsck", "--storage"]).is_err());
}

#[test]
fn the_requests_name_their_kind_and_options() {
    let gc = gc_args(&["gc", "--confirm"]).request();
    assert_eq!(gc.kind, "gc");
    assert!(gc.confirm);
    assert_eq!(gc.storage, None);
    let fsck = fsck_args(&["fsck", "--storage", "s3", "--quick"]).request();
    assert_eq!(fsck.kind, "fsck");
    assert!(!fsck.confirm);
    assert_eq!(fsck.storage.as_deref(), Some("s3"));
    assert!(fsck.quick);
}

#[test]
fn a_gc_that_only_looked_says_what_is_due_and_how_to_remove_it() {
    let lines = gc_lines(&gc_report(false, vec![gc_storage("main")]));
    assert_eq!(lines[0], "Grace period: 14 days.");
    assert_eq!(lines[1], "Uploads expired: 1.");
    assert_eq!(lines[2], "Revisions: 3 waiting, 0 due, 0 removed.");
    assert_eq!(
        lines[3],
        "main: waiting 2 files (2.0 KiB), due 1 files (1.5 KiB), removed 0 files (0 B), kept 0, failed 0"
    );
    assert_eq!(last(&lines), NOTHING_REMOVED);
}

#[test]
fn a_gc_that_was_asked_to_only_look_hints_only_when_something_is_due() {
    let quiet = GcStorage {
        due: FileTotals::default(),
        ..gc_storage("main")
    };
    let lines = gc_lines(&gc_report(false, vec![quiet]));
    assert!(!has(&lines, NOTHING_REMOVED));
    let lines = gc_lines(&gc_report(false, vec![gc_storage("main")]));
    assert!(has(&lines, NOTHING_REMOVED));
    let mut due_in_revisions = gc_report(false, vec![GcStorage::default()]);
    due_in_revisions.revisions_due = 2;
    assert!(has(&gc_lines(&due_in_revisions), NOTHING_REMOVED));
}

#[test]
fn a_confirmed_gc_reports_removals_without_the_hint() {
    let removed = GcStorage {
        removed: FileTotals {
            files: 1,
            bytes: 1536,
        },
        kept: 2,
        failed: 1,
        ..gc_storage("main")
    };
    let mut report = gc_report(true, vec![removed]);
    report.revisions_due = 4;
    report.revisions_removed = 4;
    let lines = gc_lines(&report);
    assert!(!has(&lines, NOTHING_REMOVED));
    assert_eq!(lines[2], "Revisions: 3 waiting, 4 due, 4 removed.");
    assert_eq!(
        last(&lines),
        "main: waiting 2 files (2.0 KiB), due 1 files (1.5 KiB), removed 1 files (1.5 KiB), kept 2, failed 1"
    );
}

#[test]
fn a_backend_that_cannot_be_listed_is_named_with_its_sentence() {
    let broken = GcStorage {
        storage: "s3".to_owned(),
        error: Some("the backend cannot be listed".to_owned()),
        ..GcStorage::default()
    };
    let lines = gc_lines(&gc_report(true, vec![broken]));
    assert_eq!(
        last(&lines),
        "s3: could not be worked on: the backend cannot be listed"
    );
}

#[test]
fn a_clean_check_says_so_and_names_its_mode() {
    let report = FsckReport {
        quick: true,
        storages: vec![fsck_storage("main")],
    };
    let lines = fsck_lines(&report);
    assert_eq!(lines[0], "Quick check: names and sizes only.");
    assert_eq!(
        lines[1],
        "main: checked 3 files (3.0 KiB), missing 0, wrong size 0, corrupt 0, unreadable 0, untracked 0"
    );
    assert_eq!(last(&lines), "The check is clean.");
}

#[test]
fn untracked_files_are_listed_but_do_not_make_the_check_unclean() {
    let untracked = FsckStorage {
        untracked: 5,
        ..fsck_storage("main")
    };
    let lines = fsck_lines(&fsck_report(vec![untracked]));
    assert!(lines[1].ends_with("untracked 5"));
    assert_eq!(last(&lines), "The check is clean.");
}

#[test]
fn a_damaged_file_is_named_with_its_digest_and_models() {
    let lines = fsck_lines(&fsck_report(vec![damaged_storage()]));
    assert_eq!(lines[0], "Full check: every file was read and hashed.");
    let text = format!("main: corrupt {DIGEST} models: ada/bert, ada/cat");
    assert!(has(&lines, &text));
    assert_eq!(last(&lines), "The check is not clean.");
}

#[test]
fn damage_without_models_shows_a_dash_and_the_omitted_count() {
    let storage = FsckStorage {
        omitted: 3,
        problems: vec![FsckProblem {
            kind: "missing".to_owned(),
            blake3: DIGEST.to_owned(),
            models: Vec::new(),
        }],
        missing: 4,
        ..fsck_storage("main")
    };
    let lines = fsck_lines(&fsck_report(vec![storage]));
    assert!(has(&lines, &format!("main: missing {DIGEST} models: -")));
    assert!(has(&lines, "main: 3 more damaged files not listed."));
}

#[test]
fn a_backend_that_cannot_be_checked_is_named_and_makes_the_check_unclean() {
    let broken = FsckStorage {
        storage: "s3".to_owned(),
        error: Some("the backend cannot be listed".to_owned()),
        ..FsckStorage::default()
    };
    let lines = fsck_lines(&fsck_report(vec![broken]));
    assert!(has(
        &lines,
        "s3: could not be checked: the backend cannot be listed"
    ));
    assert_eq!(last(&lines), "The check is not clean.");
}

#[test]
fn a_finished_run_prints_its_report_and_nothing_more() {
    let finished = job(
        "succeeded",
        Some(JobReport::Fsck(fsck_report(vec![fsck_storage("main")]))),
    );
    let lines = job_lines(&finished);
    assert_eq!(last(&lines), "The check is clean.");
    assert!(!lines.iter().any(|line| line.starts_with("Job ")));
}

#[test]
fn a_run_that_could_not_start_says_why() {
    let failed = job(
        "failed",
        Some(JobReport::Error("the storage is not configured".to_owned())),
    );
    let lines = job_lines(&failed);
    assert_eq!(
        lines[0],
        "The job could not run: the storage is not configured"
    );
    assert_eq!(last(&lines), "Job 7 failed.");
}

#[test]
fn an_interrupted_run_without_a_report_says_so() {
    let lines = job_lines(&job("interrupted", None));
    assert_eq!(
        lines,
        vec!["Job 7 was interrupted before it finished.".to_owned()]
    );
}

#[test]
fn a_clean_check_and_a_collection_exit_with_success() {
    let clean = job(
        "succeeded",
        Some(JobReport::Fsck(fsck_report(vec![fsck_storage("main")]))),
    );
    assert_eq!(verdict(&clean), Ok(()));
    let collected = job(
        "succeeded",
        Some(JobReport::Gc(gc_report(true, vec![gc_storage("main")]))),
    );
    assert_eq!(verdict(&collected), Ok(()));
}

#[test]
fn a_damaged_check_exits_with_failure() {
    let damaged = job(
        "succeeded",
        Some(JobReport::Fsck(fsck_report(vec![damaged_storage()]))),
    );
    assert_eq!(verdict(&damaged), Err(NOT_CLEAN_REASON));
}

#[test]
fn a_failed_run_exits_with_failure() {
    let failed = job("failed", None);
    assert_eq!(verdict(&failed), Err("the job failed"));
    let refused = job("succeeded", Some(JobReport::Error("refused".to_owned())));
    assert_eq!(verdict(&refused), Err("the job failed"));
}

#[test]
fn an_interrupted_run_exits_with_failure() {
    let interrupted = job("interrupted", None);
    assert_eq!(verdict(&interrupted), Err("the job was interrupted"));
}

#[tokio::test]
async fn polling_goes_on_through_two_running_answers() {
    let start = job("running", None);
    let finished = job(
        "succeeded",
        Some(JobReport::Gc(gc_report(true, Vec::new()))),
    );
    let answers = vec![
        Ok(job("running", None)),
        Ok(job("running", None)),
        Ok(finished.clone()),
    ];
    let (result, left) = poll(start, answers).await;
    assert_eq!(result.expect("poll"), finished);
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_run_that_already_finished_is_not_polled_again() {
    let finished = job("succeeded", None);
    let (result, left) = poll(finished.clone(), vec![Ok(job("running", None))]).await;
    assert_eq!(result.expect("poll"), finished);
    assert_eq!(left, 1);
}

#[tokio::test]
async fn a_failed_poll_is_tried_again() {
    let answers = vec![poll_failure(), Ok(job("interrupted", None))];
    let (result, left) = poll(job("running", None), answers).await;
    assert_eq!(result.expect("poll").state, "interrupted");
    assert_eq!(left, 0);
}

#[tokio::test]
async fn five_failed_polls_in_a_row_still_leave_one_more_try() {
    let mut answers: Vec<Answer> = (0..5).map(|_| poll_failure()).collect();
    answers.push(Ok(job("succeeded", None)));
    let (result, left) = poll(job("running", None), answers).await;
    assert_eq!(result.expect("poll").state, "succeeded");
    assert_eq!(left, 0);
}

#[tokio::test]
async fn the_sixth_failed_poll_gives_up_with_its_error() {
    let mut answers: Vec<Answer> = (0..6).map(|_| poll_failure()).collect();
    answers.push(Ok(job("succeeded", None)));
    let (result, left) = poll(job("running", None), answers).await;
    let err = result.expect_err("gives up");
    assert!(matches!(err, ClientError::Problem { status: 503, .. }));
    assert_eq!(left, 1);
}

#[tokio::test]
async fn the_retries_of_one_poll_start_again_at_the_next_poll() {
    let mut answers: Vec<Answer> = (0..5).map(|_| poll_failure()).collect();
    answers.push(Ok(job("running", None)));
    answers.extend((0..5).map(|_| poll_failure()));
    answers.push(Ok(job("succeeded", None)));
    let (result, left) = poll(job("running", None), answers).await;
    assert_eq!(result.expect("poll").state, "succeeded");
    assert_eq!(left, 0);
}

#[test]
fn the_command_polls_once_a_second() {
    assert_eq!(POLL_INTERVAL, Duration::from_secs(1));
}

/// Reason of a move that left the model where it was, as `verdict` words it.
const NOT_MOVED: &str = "the model was not moved";

/// The arguments of `kipu model move` from a command line.
fn move_args(args: &[&str]) -> MoveArgs {
    match parse(args).expect("parse").command {
        Command::Remote(RemoteCommand::Model(ModelCommand::Move(args))) => args,
        other => panic!("expected kipu model move, got {other:?}"),
    }
}

/// A finished move run with the given report.
fn move_job(report: MoveReport) -> JobInfo {
    job("succeeded", Some(JobReport::Move(report)))
}

/// A report of a move that copied `copied` files of `bytes` bytes in total.
fn moved(copied: u64, bytes: u64) -> MoveReport {
    MoveReport {
        model: "ada/bert".to_owned(),
        from: "default".to_owned(),
        to: "archive".to_owned(),
        copied: FileTotals {
            files: copied,
            bytes,
        },
        present: FileTotals::default(),
        error: None,
    }
}

#[test]
fn model_move_starts_a_move_of_the_model_to_the_backend() {
    let request = move_args(&["model", "move", "ada/bert", "--to", "archive"]).request();
    assert_eq!(request.kind, "move");
    assert_eq!(request.model.as_deref(), Some("ada/bert"));
    assert_eq!(request.to.as_deref(), Some("archive"));
    assert!(!request.confirm);
}

#[test]
fn a_complete_move_says_what_was_copied_and_that_old_files_wait_for_gc() {
    let mut report = moved(12, 3_500_000_000);
    report.present = FileTotals {
        files: 2,
        bytes: 10,
    };
    assert!(verdict(&move_job(report.clone())).is_ok());
    let lines = move_lines(&report);
    assert_eq!(lines[0], "Moved model ada/bert from default to archive.");
    assert!(lines[1].starts_with("Copied 12 files"));
    assert!(lines[1].contains("2 files"));
    assert!(lines[2].contains("garbage collection"));
}

#[test]
fn a_move_that_stopped_names_the_model_and_keeps_its_backend() {
    let mut report = moved(0, 0);
    report.error = Some("the copy to archive failed".to_owned());
    let lines = move_lines(&report);
    assert_eq!(
        lines[0],
        "Model ada/bert was not moved from default: the copy to archive failed"
    );
    assert_eq!(lines[1], "Model ada/bert stays on default.");
    assert_eq!(verdict(&move_job(report)), Err(NOT_MOVED));
}

#[test]
fn a_move_that_did_not_run_exits_with_failure() {
    let job = job("failed", None);
    assert_eq!(verdict(&job), Err("the job failed"));
    assert!(job_lines(&job)
        .iter()
        .any(|line| line.starts_with("Job 7 failed")));
}

#[test]
fn a_running_move_shows_its_progress_in_files_and_bytes() {
    let mut running = job("running", None);
    running.progress = Some(JobProgress {
        done: FileTotals {
            files: 3,
            bytes: 2048,
        },
        total: FileTotals {
            files: 10,
            bytes: 4096,
        },
    });
    assert_eq!(
        progress_line(&running).as_deref(),
        Some("Progress: 3 of 10 files, 2.0 KiB of 4.0 KiB.")
    );
    assert_eq!(progress_line(&job("running", None)), None);
}
