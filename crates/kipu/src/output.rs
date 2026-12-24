// SPDX-License-Identifier: Apache-2.0
//! Human-readable text for the remote commands: sizes, short revision ids, table lines, summaries
//! and the readable form of client errors.

use kipu_client::{ClientError, Digest, PullReport, PushReport};

/// Binary units from bytes up to tebibytes.
const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
/// Hex digits of a revision shown in short form.
const SHORT_HEX: usize = 12;

/// A byte count with a binary unit and one decimal place, such as `1.5 MiB`. Counts under a
/// kibibyte are shown as plain bytes.
pub(crate) fn human_bytes(bytes: u64) -> String {
    let (unit, divisor) = scale(bytes);
    if unit == 0 {
        return format!("{bytes} B");
    }
    let divisor = u128::from(divisor);
    let tenths = (u128::from(bytes) * 10 + divisor / 2) / divisor;
    format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
}

/// The unit index and its size in bytes: the largest unit that keeps the count under 1024 of it.
fn scale(bytes: u64) -> (usize, u64) {
    let mut unit = 0;
    let mut divisor = 1_u64;
    while unit + 1 < UNITS.len() && bytes / divisor >= 1024 {
        divisor *= 1024;
        unit += 1;
    }
    (unit, divisor)
}

/// The algorithm and the first twelve hex digits of a revision, such as `blake3:0123456789ab`.
pub(crate) fn short_revision(revision: &Digest) -> String {
    let hex = revision.hex();
    let short = hex.get(..SHORT_HEX).unwrap_or(&hex);
    format!("{}:{short}", revision.algorithm().as_str())
}

/// One line describing a push: that the tree was unchanged, or the new revision and what was sent.
pub(crate) fn push_summary(report: &PushReport, target: &str, branch: &str) -> String {
    let short = short_revision(&report.revision);
    if report.unchanged {
        let files = report.files;
        return format!("unchanged: {target}@{branch} is already at {short} ({files} files)");
    }
    let (files, uploaded) = (report.files, report.uploaded_files);
    let sent = human_bytes(report.uploaded_bytes);
    format!("pushed {short} to {target}@{branch}: {files} files, {uploaded} uploaded ({sent})")
}

/// One line describing a pull: the revision, the destination and how each file was obtained.
pub(crate) fn pull_summary(report: &PullReport, dest: &str) -> String {
    let short = short_revision(&report.revision);
    let downloaded = human_bytes(report.downloaded_bytes);
    let (files, fetched, cached) = (
        report.files,
        report.downloaded_files,
        report.from_cache_files,
    );
    format!(
        "pulled {short} into {dest}: {files} files, {fetched} downloaded ({downloaded}), {cached} reused from cache"
    )
}

/// A repository row for `kipu ls`: `namespace/name  visibility`.
pub(crate) fn model_line(namespace: &str, name: &str, visibility: &str) -> String {
    format!("{namespace}/{name}  {visibility}")
}

/// A file row for `kipu ls`: a right-aligned size, two spaces, then the path.
pub(crate) fn file_line(size: u64, path: &str) -> String {
    let size = human_bytes(size);
    format!("{size:>10}  {path}")
}

/// A history row for `kipu log`: short revision, time, author and the first line of the message.
pub(crate) fn commit_line(revision: &Digest, at: &str, author: &str, message: &str) -> String {
    let short = short_revision(revision);
    let subject = message.lines().next().unwrap_or_default();
    format!("{short}  {at}  {author}  {subject}")
}

/// The answer to `kipu whoami`. It never includes the token.
pub(crate) fn whoami(handle: &str, id: &str, admin: bool) -> String {
    let role = if admin { "yes" } else { "no" };
    format!("handle: {handle}\nid: {id}\ninstance administrator: {role}")
}

/// The message a user sees for a failed client call. It never includes the token.
pub(crate) fn explain(err: ClientError) -> String {
    match err {
        ClientError::Config(reason)
        | ClientError::SignatureRequired(reason)
        | ClientError::Provenance(reason) => reason,
        ClientError::Io(err) => format!("local file error: {err}"),
        ClientError::Http(err) => format!("cannot reach the server: {err}"),
        ClientError::Problem {
            status,
            slug,
            detail,
            ..
        } => problem_text(status, &slug, detail),
        ClientError::Protocol(reason) => format!("the server gave an unexpected answer: {reason}"),
        ClientError::DigestMismatch {
            path,
            expected,
            actual,
        } => format!("{path} arrived corrupted: expected {expected}, got {actual}"),
        ClientError::RefMoved { current } => ref_moved_text(current.as_ref()),
        ClientError::NothingToCommit => {
            "nothing to commit: the directory holds no files".to_owned()
        }
        ClientError::InvalidPath(reason) => format!("invalid path: {reason}"),
        err @ ClientError::UnregisteredKey { .. } => err.to_string(),
    }
}

/// The server's detail when it gave one, else its status and problem slug.
fn problem_text(status: u16, slug: &str, detail: String) -> String {
    if !detail.is_empty() {
        return detail;
    }
    if slug.is_empty() {
        return format!("the server answered HTTP {status}");
    }
    format!("the server answered HTTP {status} ({slug})")
}

fn ref_moved_text(current: Option<&Digest>) -> String {
    let now = current.map_or_else(String::new, |head| {
        format!(" (it is now at {})", short_revision(head))
    });
    format!("the branch moved on the server while pushing{now}; run `kipu pull` and retry the push")
}
