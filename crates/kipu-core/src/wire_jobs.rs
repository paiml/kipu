// SPDX-License-Identifier: Apache-2.0
//! JSON bodies of the maintenance job routes, and the reports that finished jobs leave.

use serde::{Deserialize, Serialize};

/// `POST /api/v1/admin/jobs` request body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRequest {
    /// `gc`, `fsck` or `move`.
    pub kind: String,
    /// `gc`: remove what is due. Without it the run only looks.
    #[serde(default)]
    pub confirm: bool,
    /// `fsck`: check only this backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    /// `fsck`: compare names and sizes without reading the files.
    #[serde(default)]
    pub quick: bool,
    /// `move`: the model to move, as `namespace/name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// `move`: the backend that is to hold its files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// One run of a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobInfo {
    /// Number of the run.
    pub id: u64,
    /// `running`, `succeeded`, `failed` or `interrupted`.
    pub state: String,
    /// What the run was asked to do.
    pub request: JobRequest,
    /// Handle of the administrator who started it, or `system`.
    pub started_by: String,
    /// RFC 3339 UTC timestamp.
    pub started_at: String,
    /// RFC 3339 UTC timestamp, `null` while it runs.
    pub finished_at: Option<String>,
    /// What the run found and did, `null` while it runs and after an interruption.
    pub report: Option<JobReport>,
    /// How far a running job got. Only a move says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<JobProgress>,
}

/// How far a running job got.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobProgress {
    /// What is done.
    pub done: FileTotals,
    /// What there is to do.
    pub total: FileTotals,
}

/// `GET /api/v1/admin/jobs` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobList {
    /// The most recent runs, newest first.
    pub jobs: Vec<JobInfo>,
}

/// What a finished job reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobReport {
    /// Garbage collection.
    Gc(GcReport),
    /// Integrity check.
    Fsck(FsckReport),
    /// A model moved to another backend.
    Move(MoveReport),
    /// The job could not run at all; a fixed sentence that says why.
    Error(String),
}

/// What a garbage collection found and removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    /// Whether it was allowed to remove anything.
    pub confirmed: bool,
    /// Days something must have been unused.
    pub grace_days: i64,
    /// Uploads that had lapsed and were cleaned up.
    pub uploads_expired: u64,
    /// Unreachable revisions still inside the grace period.
    pub revisions_waiting: u64,
    /// Unreachable revisions past it. After a confirmed run, those that were removed.
    pub revisions_due: u64,
    /// Revisions removed.
    pub revisions_removed: u64,
    /// One entry per configured backend.
    pub storages: Vec<GcStorage>,
}

/// What a garbage collection did on one backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcStorage {
    /// Name of the backend.
    pub storage: String,
    /// Unused files still inside the grace period.
    pub waiting: FileTotals,
    /// Unused files past it, before anything was removed.
    pub due: FileTotals,
    /// Files removed.
    pub removed: FileTotals,
    /// Due files that were kept, because something used them again or was storing them.
    pub kept: u64,
    /// Files the backend failed to delete. The next runs try them again.
    pub failed: u64,
    /// Why the backend could not be worked on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A number of files and their size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTotals {
    /// How many files.
    pub files: u64,
    /// Their bytes. Files whose size is not known count as zero.
    pub bytes: u64,
}

impl FileTotals {
    /// Count one more file.
    pub fn add(&mut self, bytes: u64) {
        self.files += 1;
        self.bytes += bytes;
    }
}

/// What moving a model to another backend did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveReport {
    /// The model, as `namespace/name`.
    pub model: String,
    /// The backend that held its files.
    pub from: String,
    /// The backend that was asked for.
    pub to: String,
    /// Files copied by this run.
    pub copied: FileTotals,
    /// Files that already were on the new backend.
    pub present: FileTotals,
    /// Why the model stayed where it was; `None` after a complete move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What an integrity check found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsckReport {
    /// Whether only names and sizes were compared.
    pub quick: bool,
    /// One entry per checked backend.
    pub storages: Vec<FsckStorage>,
}

impl FsckReport {
    /// Whether nothing is damaged and every backend could be checked. Untracked files are not
    /// damage: garbage collection removes them.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.storages.iter().all(|storage| {
            storage.error.is_none()
                && storage.missing == 0
                && storage.wrong_size == 0
                && storage.corrupt == 0
                && storage.unreadable == 0
        })
    }
}

/// What an integrity check found on one backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsckStorage {
    /// Name of the backend.
    pub storage: String,
    /// Files checked.
    pub checked: FileTotals,
    /// Files the database lists and the backend does not have.
    pub missing: u64,
    /// Files with another size than recorded.
    pub wrong_size: u64,
    /// Files whose bytes do not match their digest.
    pub corrupt: u64,
    /// Files that could not be read.
    pub unreadable: u64,
    /// Files on the backend that the database does not know.
    pub untracked: u64,
    /// The damaged files, up to a limit.
    pub problems: Vec<FsckProblem>,
    /// Damaged files left out of `problems`.
    pub omitted: u64,
    /// Why the backend could not be checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One damaged file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsckProblem {
    /// `missing`, `wrong_size`, `corrupt` or `unreadable`.
    pub kind: String,
    /// BLAKE3 as 64 hex digits.
    pub blake3: String,
    /// Models that list the file, as `namespace/name`.
    pub models: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_names_its_kind_and_round_trips() {
        let report = JobReport::Gc(GcReport::default());
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.starts_with("{\"gc\":{\"confirmed\":false"));
        assert_eq!(serde_json::from_str::<JobReport>(&text).unwrap(), report);
    }

    #[test]
    fn untracked_files_are_not_damage_but_everything_else_is() {
        let with = |storage: FsckStorage| FsckReport {
            quick: false,
            storages: vec![storage],
        };
        let base = FsckStorage::default;
        assert!(with(FsckStorage {
            untracked: 3,
            ..base()
        })
        .is_clean());
        assert!(!with(FsckStorage {
            missing: 1,
            ..base()
        })
        .is_clean());
        assert!(!with(FsckStorage {
            corrupt: 1,
            ..base()
        })
        .is_clean());
        let error = Some("down".to_owned());
        assert!(!with(FsckStorage { error, ..base() }).is_clean());
    }

    #[test]
    fn a_request_needs_only_its_kind_and_refuses_unknown_options() {
        let request: JobRequest = serde_json::from_str("{\"kind\":\"gc\"}").unwrap();
        assert!(!request.confirm);
        assert!(serde_json::from_str::<JobRequest>("{\"kind\":\"gc\",\"force\":true}").is_err());
    }
}
