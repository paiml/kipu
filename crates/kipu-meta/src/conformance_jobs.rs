// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for the runs of maintenance jobs. Called from `run_conformance`.

use crate::conformance::{check, ctx};
use crate::{JobKind, JobState, MetadataStore};

const STARTED: &str = "2026-03-02T08:00:00Z";
const ENDED: &str = "2026-03-02T08:05:00Z";

/// Run every check of this module. Each check ends the runs it starts, so the next one finds
/// nothing running.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    store
        .interrupt_jobs(STARTED)
        .await
        .map_err(ctx("clear running jobs"))?;
    one_job_at_a_time(store).await?;
    two_starts_at_once_give_one_run(store).await?;
    finishing_twice_is_refused(store).await?;
    finishing_with_running_is_refused(store).await?;
    interrupting_ends_running_jobs(store).await?;
    texts_come_back_exactly(store).await?;
    the_list_is_newest_first_and_limited(store).await?;
    the_latest_run_is_kept_per_kind(store).await
}

/// Start a run that must be accepted.
async fn begin<S: MetadataStore>(store: &S, kind: JobKind) -> Result<u64, String> {
    store
        .start_job(kind, "{}", "admin", STARTED)
        .await
        .map_err(ctx("start job"))?
        .ok_or_else(|| "a job was refused while none was running".to_owned())
}

async fn one_job_at_a_time<S: MetadataStore>(store: &S) -> Result<(), String> {
    let first = begin(store, JobKind::Gc).await?;
    let other_kind = store
        .start_job(JobKind::Fsck, "{}", "admin", STARTED)
        .await
        .map_err(ctx("second start"))?;
    check(other_kind.is_none(), "a second job of another kind waits")?;
    let same_kind = store
        .start_job(JobKind::Gc, "{}", "admin", STARTED)
        .await
        .map_err(ctx("same kind start"))?;
    check(same_kind.is_none(), "a second job of the same kind waits")?;
    check(
        store
            .finish_job(first, JobState::Succeeded, "{}", ENDED)
            .await
            .map_err(ctx("finish first"))?,
        "the running job finishes",
    )?;
    let next = begin(store, JobKind::Fsck).await?;
    store
        .finish_job(next, JobState::Succeeded, "{}", ENDED)
        .await
        .map_err(ctx("finish next"))?;
    Ok(())
}

async fn two_starts_at_once_give_one_run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let (a, b) = tokio::join!(
        store.start_job(JobKind::Gc, "{}", "admin", STARTED),
        store.start_job(JobKind::Fsck, "{}", "admin", STARTED)
    );
    let results = [
        a.map_err(ctx("first concurrent start"))?,
        b.map_err(ctx("second concurrent start"))?,
    ];
    let started: Vec<u64> = results.iter().flatten().copied().collect();
    check(started.len() == 1, "two starts at once give one run")?;
    store
        .finish_job(started[0], JobState::Failed, "{}", ENDED)
        .await
        .map_err(ctx("finish concurrent run"))?;
    Ok(())
}

async fn finishing_twice_is_refused<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = begin(store, JobKind::Gc).await?;
    let first = store
        .finish_job(id, JobState::Succeeded, "first", ENDED)
        .await
        .map_err(ctx("finish once"))?;
    check(first, "the first finish is accepted")?;
    let second = store
        .finish_job(id, JobState::Failed, "second", ENDED)
        .await
        .map_err(ctx("finish twice"))?;
    check(!second, "a second finish is refused")?;
    let job = store
        .get_job(id)
        .await
        .map_err(ctx("read finished job"))?
        .ok_or("the finished job is missing")?;
    check(
        job.state == JobState::Succeeded && job.result.as_deref() == Some("first"),
        "the second finish changes nothing",
    )
}

async fn finishing_with_running_is_refused<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = begin(store, JobKind::Fsck).await?;
    check(
        store
            .finish_job(id, JobState::Running, "{}", ENDED)
            .await
            .is_err(),
        "finishing as running is refused",
    )?;
    let job = store
        .get_job(id)
        .await
        .map_err(ctx("read refused job"))?
        .ok_or("the job is missing")?;
    check(job.state == JobState::Running, "the job keeps running")?;
    store
        .finish_job(id, JobState::Succeeded, "{}", ENDED)
        .await
        .map_err(ctx("finish after refusal"))?;
    Ok(())
}

async fn interrupting_ends_running_jobs<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = begin(store, JobKind::Gc).await?;
    let changed = store
        .interrupt_jobs(ENDED)
        .await
        .map_err(ctx("interrupt"))?;
    check(changed == 1, "the running job is interrupted")?;
    let job = store
        .get_job(id)
        .await
        .map_err(ctx("read interrupted job"))?
        .ok_or("the interrupted job is missing")?;
    check(
        job.state == JobState::Interrupted
            && job.result.is_none()
            && job.finished_at.as_deref() == Some(ENDED),
        "an interrupted job has no result and an end time",
    )?;
    let again = store
        .interrupt_jobs(ENDED)
        .await
        .map_err(ctx("interrupt again"))?;
    check(again == 0, "nothing is interrupted twice")?;
    check(
        !store
            .finish_job(id, JobState::Succeeded, "{}", ENDED)
            .await
            .map_err(ctx("finish interrupted"))?,
        "an interrupted job cannot finish",
    )
}

async fn texts_come_back_exactly<S: MetadataStore>(store: &S) -> Result<(), String> {
    let options = "{\"note\": \" spaced \\\"quoted\\\" \u{fc}nicode \"}\n";
    let started_by = "ops \u{fc}ser";
    let result = "Removed 12 files,\t3.4 GB \n";
    let id = store
        .start_job(JobKind::Gc, options, started_by, STARTED)
        .await
        .map_err(ctx("start with texts"))?
        .ok_or("a job was refused while none was running")?;
    store
        .finish_job(id, JobState::Succeeded, result, ENDED)
        .await
        .map_err(ctx("finish with texts"))?;
    let job = store
        .get_job(id)
        .await
        .map_err(ctx("read texts"))?
        .ok_or("the job with texts is missing")?;
    check(job.options == options, "options come back exactly")?;
    check(
        job.started_by == started_by,
        "started_by comes back exactly",
    )?;
    check(job.started_at == STARTED, "started_at comes back exactly")?;
    check(
        job.finished_at.as_deref() == Some(ENDED),
        "finished_at comes back exactly",
    )?;
    check(
        job.result.as_deref() == Some(result),
        "result comes back exactly",
    )
}

async fn the_list_is_newest_first_and_limited<S: MetadataStore>(store: &S) -> Result<(), String> {
    let mut ids = Vec::new();
    for kind in [JobKind::Gc, JobKind::Fsck, JobKind::Gc] {
        let id = begin(store, kind).await?;
        store
            .finish_job(id, JobState::Succeeded, "{}", ENDED)
            .await
            .map_err(ctx("finish listed run"))?;
        ids.push(id);
    }
    let (oldest, middle, newest) = (ids[0], ids[1], ids[2]);
    let all = store.list_jobs(1000).await.map_err(ctx("list jobs"))?;
    let listed: Vec<u64> = all.iter().map(|j| j.id).collect();
    check(
        listed.windows(2).all(|pair| pair[0] > pair[1]),
        "runs are listed newest first",
    )?;
    check(
        listed.first() == Some(&newest),
        "the newest run comes first",
    )?;
    let two = store.list_jobs(2).await.map_err(ctx("list two"))?;
    let heads: Vec<u64> = two.iter().map(|j| j.id).collect();
    check(heads == [newest, middle], "the limit keeps the newest runs")?;
    check(!heads.contains(&oldest), "older runs are cut by the limit")
}

async fn the_latest_run_is_kept_per_kind<S: MetadataStore>(store: &S) -> Result<(), String> {
    let fsck = begin(store, JobKind::Fsck).await?;
    store
        .finish_job(fsck, JobState::Succeeded, "{}", ENDED)
        .await
        .map_err(ctx("finish fsck"))?;
    let gc = begin(store, JobKind::Gc).await?;
    store
        .finish_job(gc, JobState::Failed, "{}", ENDED)
        .await
        .map_err(ctx("finish gc"))?;
    let latest_gc = store
        .latest_job(JobKind::Gc)
        .await
        .map_err(ctx("latest gc"))?;
    check(
        latest_gc.map(|j| j.id) == Some(gc),
        "the latest gc run is the newest gc run",
    )?;
    let latest_fsck = store
        .latest_job(JobKind::Fsck)
        .await
        .map_err(ctx("latest fsck"))?;
    check(
        latest_fsck.map(|j| j.id) == Some(fsck),
        "the latest fsck run is not the newer gc run",
    )
}
