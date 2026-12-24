// SPDX-License-Identifier: Apache-2.0
//! Maintenance jobs: starting garbage collection or an integrity check, and reading their runs.

use kipu_core::wire_jobs::{JobInfo, JobList, JobRequest};

use crate::error::ClientError;
use crate::Client;

/// The collection of job runs, shared by the start and list routes.
const JOBS: &str = "/api/v1/admin/jobs";

impl Client {
    /// Start a maintenance job. The answer is the new run, still `running`; poll [`Client::job`]
    /// until it finishes. Only instance administrators may start a job.
    pub async fn start_job(&self, request: &JobRequest) -> Result<JobInfo, ClientError> {
        self.http.json(self.http.post(JOBS).json(request)).await
    }

    /// One run, by its number.
    pub async fn job(&self, id: u64) -> Result<JobInfo, ClientError> {
        let path = format!("{JOBS}/{id}");
        self.http.json(self.http.get(&path)).await
    }

    /// The most recent runs, newest first.
    pub async fn list_jobs(&self) -> Result<JobList, ClientError> {
        self.http.json(self.http.get(JOBS)).await
    }
}
