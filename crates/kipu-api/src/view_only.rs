// SPDX-License-Identifier: Apache-2.0
//! What a View-only repository still serves to readers without a read grant: small text
//! files, and the images that the revision's `README.md` shows with a relative URL. Everything else stays behind the `view-only` refusal.
//!
//! Relative URLs are found by scanning the Markdown source for `![alt](target)` and
//! `<img src="target">`, which is the same set the card renderer turns into images.

use kipu_core::access::Action;
use kipu_meta::{EntryRow, Repo};
use percent_encoding::percent_decode_str;

use crate::auth::Auth;
use crate::problem::ProblemKind;
use crate::repo_auth::{authorize, Refusal};
use crate::state::AppState;

/// The only file the images are taken from.
const README: &str = "README.md";
/// Extensions served as text, compared without regard to case.
const TEXT_EXTENSIONS: [&str; 13] = [
    "md", "txt", "json", "yaml", "yml", "toml", "csv", "tsv", "rst", "cfg", "ini", "xml", "html",
];
/// Extensions of the images a README can show.
const IMAGE_EXTENSIONS: [&str; 6] = ["png", "jpg", "jpeg", "gif", "webp", "svg"];

/// The lower-case extension of the file name in `path`, if it has one.
fn extension_of(path: &str) -> Option<String> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let (_, extension) = base.rsplit_once('.')?;
    Some(extension.to_ascii_lowercase())
}

fn has_extension(path: &str, allowed: &[&str]) -> bool {
    extension_of(path).is_some_and(|ext| allowed.contains(&ext.as_str()))
}

/// What the caller may fetch from a repository: everything, or only what View-only rules admit.
pub(crate) enum Access {
    /// A read grant, or a repository that is open to the caller.
    Full(Repo),
    /// View-only without a grant: the repository, and the refusal for files that are not admitted.
    ViewOnly(Repo, Refusal),
}

impl Access {
    pub(crate) fn repo(&self) -> &Repo {
        match self {
            Self::Full(repo) | Self::ViewOnly(repo, _) => repo,
        }
    }
}

/// The repository for a download. A View-only refusal is re-authorized as a tree view, which
/// applies the repository and token checks that a read needs.
pub(crate) async fn download_access(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
) -> Result<Access, Refusal> {
    match authorize(state, auth, namespace, name, Action::DownloadFile).await {
        Ok(repo) => Ok(Access::Full(repo)),
        Err(refusal) if refusal.kind == ProblemKind::ViewOnly => {
            let repo = authorize(state, auth, namespace, name, Action::ViewTree).await?;
            Ok(Access::ViewOnly(repo, refusal))
        }
        Err(refusal) => Err(refusal),
    }
}

/// Whether a View-only reader may fetch `entry`, one of the files `rows` of its revision.
pub(crate) async fn may_read(
    state: &AppState,
    repo: &Repo,
    entry: &EntryRow,
    rows: &[EntryRow],
) -> bool {
    let limit = state.config.limits.view_only_text_bytes;
    if entry.size <= limit && has_extension(&entry.path, &TEXT_EXTENSIONS) {
        return true;
    }
    has_extension(&entry.path, &IMAGE_EXTENSIONS)
        && readme_shows(state, repo, &entry.path, rows, limit).await
}

/// Whether the README among `rows` references the image at `path` with a relative URL.
async fn readme_shows(
    state: &AppState,
    repo: &Repo,
    path: &str,
    rows: &[EntryRow],
    limit: u64,
) -> bool {
    let Some(readme) = rows
        .iter()
        .find(|row| row.path == README && row.size <= limit)
    else {
        return false;
    };
    let Ok(store) = state.blobs_of(repo) else {
        return false;
    };
    let Ok(stream) = store.get(&readme.blake3, None).await else {
        return false;
    };
    let Ok(bytes) = kipu_storage::collect(stream).await else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    image_paths(&text).iter().any(|found| found == path)
}

/// The repository paths of every image that `markdown` references with a relative URL.
pub(crate) fn image_paths(markdown: &str) -> Vec<String> {
    markdown_targets(markdown)
        .into_iter()
        .chain(html_targets(markdown))
        .filter_map(|target| relative_path(&target))
        .collect()
}

/// Targets of `![alt](target "title")` images.
fn markdown_targets(text: &str) -> Vec<String> {
    text.match_indices("![")
        .filter_map(|(at, _)| {
            let rest = &text[at + 2..];
            let after = &rest[rest.find("](")? + 2..];
            let inside = &after[..after.find(')')?];
            let target = inside.split_whitespace().next()?;
            Some(target.trim_matches(['<', '>']).to_owned())
        })
        .collect()
}

/// Values of the `src` attribute of `<img>` tags.
fn html_targets(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    lower
        .match_indices("<img")
        .filter_map(|(at, _)| {
            let tag = &text[at..at + lower[at..].find('>')?];
            let lower_tag = &lower[at..at + tag.len()];
            attribute_value(tag, lower_tag.find("src=")? + 4)
        })
        .collect()
}

/// The attribute value that starts at `from` in `tag`, quoted or bare.
fn attribute_value(tag: &str, from: usize) -> Option<String> {
    let rest = &tag[from..];
    let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''));
    let value = match quote {
        Some(q) => rest[1..].split(q).next()?,
        None => rest.split_whitespace().next()?,
    };
    Some(value.to_owned())
}

/// A relative URL as a repository path, without query or fragment. `None` for an absolute URL,
/// one with a scheme, a root-relative one, or one that climbs above the repository root.
fn relative_path(target: &str) -> Option<String> {
    let bare = target.split(['?', '#']).next()?;
    let decoded = percent_decode_str(bare).decode_utf8().ok()?;
    if decoded.starts_with('/') || decoded.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}
