// SPDX-License-Identifier: Apache-2.0
//! `kipu smoke`: exercise a running instance end to end and stop at the first failing step.
//! The tag, View-only, purge and deletion steps live in `smoke_lifecycle`.

use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::time::Instant;

use anyhow::{anyhow, Context as _, Result};
use kipu_client::{Client, ClientConfig, Digest};

use crate::output;
use crate::smoke_lifecycle as lifecycle;
use crate::smoke_steps as steps;
use crate::smoke_support::{new_run_id, Scratch};

/// The repository every run pushes to. It is private and reused between runs.
pub(crate) const MODEL: &str = "kipu-smoke";
/// The branch that the steps push to and pull from.
pub(crate) const BRANCH: &str = "main";

/// What a step that did not fail reports.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The step passed. An optional note is printed under its line.
    Passed(Option<String>),
    /// The step does not apply to this server, with the reason. It is not a failure.
    Skipped(String),
}

/// The result of one step: its outcome, or the reason it failed.
pub(crate) type StepResult = Result<Outcome>;

/// A step's future, which borrows the context for as long as it runs.
pub(crate) type StepFuture<'a> = Pin<Box<dyn Future<Output = StepResult> + 'a>>;

/// A named check over the shared context `C`.
pub(crate) struct Step<C> {
    /// Name printed in the step's line.
    pub(crate) name: &'static str,
    /// The check itself.
    pub(crate) run: for<'a> fn(&'a mut C) -> StepFuture<'a>,
}

/// What every step reads and writes during one run.
pub(crate) struct Context {
    /// Server address without a trailing slash.
    pub(crate) endpoint: String,
    /// The bearer token the run uses.
    pub(crate) token: String,
    /// Size of the large file in MiB.
    pub(crate) large_mib: u32,
    /// Plain HTTP for the checks that look at raw answers.
    pub(crate) http: reqwest::Client,
    /// The client for the run, with its cache inside the scratch directory.
    pub(crate) client: Client,
    /// Temporary files of the run, removed when the run ends.
    pub(crate) scratch: Scratch,
    /// Time of the run in nanoseconds, written into every commit message and `run.json`.
    pub(crate) run_id: u64,
    /// The account behind the token, set by the identity step.
    pub(crate) handle: String,
    /// The revision that the first push made.
    pub(crate) first_revision: Option<Digest>,
    /// Name of the throwaway model of the purge and delete steps, once the purge step made it.
    pub(crate) throwaway: Option<String>,
}

impl Context {
    /// Set up the scratch directory and the client for a run.
    pub(crate) fn new(endpoint: &str, token: &str, large_mib: u32) -> Result<Self> {
        let scratch = Scratch::create("run").context("creating the scratch directory")?;
        let endpoint = endpoint.trim_end_matches('/').to_owned();
        let client = Client::new(ClientConfig {
            endpoint: endpoint.clone(),
            token: Some(token.to_owned()),
            cache_dir: scratch.join("cache"),
        })
        .map_err(|err| anyhow!(output::explain(err)))?;
        Ok(Self {
            endpoint,
            token: token.to_owned(),
            large_mib,
            http: reqwest::Client::new(),
            client,
            scratch,
            run_id: new_run_id(),
            handle: String::new(),
            first_revision: None,
            throwaway: None,
        })
    }

    /// The full address of a server path such as `/healthz`.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.endpoint)
    }

    /// The directory that the pushes commit.
    pub(crate) fn source(&self) -> std::path::PathBuf {
        self.scratch.join("source")
    }
}

/// The steps in the order they run: the opening steps of `smoke_steps`, the lifecycle steps of
/// `smoke_lifecycle`, then the closing steps of `smoke_steps`.
pub(crate) fn table() -> Vec<Step<Context>> {
    let mut all = opening_steps();
    all.extend(lifecycle_steps());
    all.extend(closing_steps());
    all
}

/// Steps 11 to 14: tags, View-only, and the purge step that makes the throwaway model which the
/// delete step removes.
fn lifecycle_steps() -> Vec<Step<Context>> {
    vec![
        Step {
            name: "tag",
            run: |ctx| Box::pin(lifecycle::tag(ctx)),
        },
        Step {
            name: "view-only",
            run: |ctx| Box::pin(lifecycle::view_only(ctx)),
        },
        Step {
            name: "purge",
            run: |ctx| Box::pin(lifecycle::purge(ctx)),
        },
        Step {
            name: "delete and restore",
            run: |ctx| Box::pin(lifecycle::delete_restore(ctx)),
        },
    ]
}

/// Steps 1 to 10: health through the second commit.
fn opening_steps() -> Vec<Step<Context>> {
    vec![
        Step {
            name: "health",
            run: |ctx| Box::pin(steps::health(ctx)),
        },
        Step {
            name: "identity",
            run: |ctx| Box::pin(steps::identity(ctx)),
        },
        Step {
            name: "protocol guard",
            run: |ctx| Box::pin(steps::protocol_guard(ctx)),
        },
        Step {
            name: "model",
            run: |ctx| Box::pin(steps::model(ctx)),
        },
        Step {
            name: "push",
            run: |ctx| Box::pin(steps::push(ctx)),
        },
        Step {
            name: "pull",
            run: |ctx| Box::pin(steps::pull(ctx)),
        },
        Step {
            name: "warm pull",
            run: |ctx| Box::pin(steps::warm_pull(ctx)),
        },
        Step {
            name: "ranges",
            run: |ctx| Box::pin(steps::ranges(ctx)),
        },
        Step {
            name: "unchanged push",
            run: |ctx| Box::pin(steps::unchanged_push(ctx)),
        },
        Step {
            name: "second commit",
            run: |ctx| Box::pin(steps::second_commit(ctx)),
        },
    ]
}

/// The last two steps: the private model is invisible to anonymous callers, and the uploader.
fn closing_steps() -> Vec<Step<Context>> {
    vec![
        Step {
            name: "visibility",
            run: |ctx| Box::pin(steps::visibility(ctx)),
        },
        Step {
            name: "card page",
            run: |ctx| Box::pin(steps::card_page(ctx)),
        },
    ]
}

/// Run the steps in order, printing one line per step as it finishes. Stops at the first failure,
/// whose line names the step and gives the reason, and returns an error that names the step.
/// Returns how many steps passed.
pub(crate) async fn run_steps<C>(
    steps: &[Step<C>],
    ctx: &mut C,
    out: &mut dyn Write,
) -> Result<usize> {
    let mut passed = 0;
    for step in steps {
        let started = Instant::now();
        let result = (step.run)(ctx).await;
        let millis = started.elapsed().as_millis();
        match result {
            Ok(Outcome::Passed(note)) => {
                passed += 1;
                writeln!(out, "ok    {}  ({millis} ms)", step.name)?;
                if let Some(note) = note {
                    writeln!(out, "      {note}")?;
                }
            }
            Ok(Outcome::Skipped(why)) => {
                writeln!(out, "skip  {}: {why}", step.name)?;
            }
            Err(err) => {
                writeln!(out, "FAIL  {}: {err:#}", step.name)?;
                return Err(anyhow!("smoke stopped at step {}", step.name));
            }
        }
    }
    Ok(passed)
}

/// `kipu smoke`: run every step against the server, printing to standard output.
pub(crate) async fn run(endpoint: &str, token: &str, large_mib: u32) -> Result<()> {
    run_to(endpoint, token, large_mib, &mut std::io::stdout()).await
}

/// The same run, with its lines written to `out`.
pub(crate) async fn run_to(
    endpoint: &str,
    token: &str,
    large_mib: u32,
    out: &mut dyn Write,
) -> Result<()> {
    let started = Instant::now();
    let mut ctx = Context::new(endpoint, token, large_mib)?;
    let passed = run_steps(&table(), &mut ctx, out).await?;
    writeln!(
        out,
        "smoke passed: {passed} steps in {:.2} s",
        started.elapsed().as_secs_f64()
    )?;
    Ok(())
}
