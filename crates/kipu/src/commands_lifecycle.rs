// SPDX-License-Identifier: Apache-2.0
//! Bodies and output text of the lifecycle commands: tags, visibility, deletion, restore and
//! purge. The text functions are pure so the tests can check them without a server.

use anyhow::{anyhow, bail, Result};
use kipu_client::{Client, Digest, RefKind};
use kipu_core::wire::{LifecycleResponse, PurgeResponse, RefInfo};

use crate::cli_lifecycle::{ModelLifecycle, PurgeArgs, TagCommand};
use crate::commands::remote_error;
use crate::output;

/// Prefix of the full name of a tag.
const TAG_PREFIX: &str = "refs/tags/";
/// Prefix of the full name of a branch.
const HEAD_PREFIX: &str = "refs/heads/";
/// Shown where the server gave no date.
const UNKNOWN_TIME: &str = "an unknown time";

/// Run a `kipu tag` command.
pub(crate) async fn tag(client: &Client, command: TagCommand) -> Result<()> {
    match command {
        TagCommand::Create {
            repo,
            tag,
            revision,
        } => tag_create(client, (&repo.namespace, &repo.name), &tag, revision).await,
        TagCommand::Ls { repo } => {
            let refs = client
                .refs(&repo.namespace, &repo.name)
                .await
                .map_err(remote_error)?;
            for line in tag_lines(&refs.refs) {
                println!("{line}");
            }
            Ok(())
        }
        TagCommand::Rm { repo, tag } => {
            client
                .delete_ref(&repo.namespace, &repo.name, RefKind::Tag, &tag)
                .await
                .map_err(remote_error)?;
            println!("deleted tag {tag}");
            Ok(())
        }
    }
}

async fn tag_create(
    client: &Client,
    (namespace, name): (&str, &str),
    tag: &str,
    revision: Option<String>,
) -> Result<()> {
    let target = match revision {
        Some(spec) => {
            let refs = client.refs(namespace, name).await.map_err(remote_error)?;
            find_revision(&refs.refs, &spec)?
        }
        None => default_head(client, namespace, name).await?,
    };
    let made = client
        .create_tag(namespace, name, tag, target)
        .await
        .map_err(remote_error)?;
    println!("{}", tag_created(tag, &made.revision));
    Ok(())
}

/// The head of the default branch, or an error when the model has no commits yet.
async fn default_head(client: &Client, namespace: &str, name: &str) -> Result<Digest> {
    let model = client
        .get_model(namespace, name)
        .await
        .map_err(remote_error)?;
    model.head.ok_or_else(|| {
        anyhow!(
            "{namespace}/{name} has no commits on {} yet, so there is nothing to tag",
            model.default_branch
        )
    })
}

/// Run a `kipu model` lifecycle command.
pub(crate) async fn model(client: &Client, command: ModelLifecycle) -> Result<()> {
    match command {
        ModelLifecycle::Visibility { repo, visibility } => {
            let keyword = visibility.as_str();
            let done = client
                .set_visibility(&repo.namespace, &repo.name, keyword)
                .await
                .map_err(remote_error)?;
            println!(
                "{}",
                visibility_line(&done.namespace, &done.name, &done.visibility)
            );
        }
        ModelLifecycle::Rm { repo } => {
            let done = client
                .delete_model(&repo.namespace, &repo.name)
                .await
                .map_err(remote_error)?;
            println!("{}", deleted_message(&done));
        }
        ModelLifecycle::Restore { repo } => {
            let done = client
                .restore_model(&repo.namespace, &repo.name)
                .await
                .map_err(remote_error)?;
            println!("restored {}/{}", done.namespace, done.name);
        }
        ModelLifecycle::Deleted => list_deleted(client).await?,
        ModelLifecycle::Purge { repo } => {
            client
                .hard_delete_model(&repo.namespace, &repo.name)
                .await
                .map_err(remote_error)?;
            println!("removed {repo} for good");
        }
    }
    Ok(())
}

async fn list_deleted(client: &Client) -> Result<()> {
    let deleted = client.deleted_models().await.map_err(remote_error)?;
    for model in &deleted.models {
        println!("{}", deleted_line(model));
    }
    if deleted.models.is_empty() {
        eprintln!("no deleted models");
    }
    Ok(())
}

/// Run `kipu purge`: preview without `--yes`, remove the bytes with it.
pub(crate) async fn purge(client: &Client, args: PurgeArgs) -> Result<()> {
    let repo = &args.repo;
    let report = client
        .purge_file(
            &repo.namespace,
            &repo.name,
            args.target(),
            &args.reason,
            args.yes,
        )
        .await
        .map_err(remote_error)?;
    if args.yes && !report.purged {
        bail!("the server did not remove the bytes of {}", report.blake3);
    }
    println!("{}", purge_text(&report, args.yes));
    Ok(())
}

/// `tag NAME -> short revision`, the answer of `tag create`.
pub(crate) fn tag_created(tag: &str, revision: &Digest) -> String {
    format!("tag {tag} -> {}", output::short_revision(revision))
}

/// One line per tag, `NAME  short revision`, in the order the server gave them.
pub(crate) fn tag_lines(refs: &[RefInfo]) -> Vec<String> {
    refs.iter()
        .filter_map(|info| {
            let tag = info.name.strip_prefix(TAG_PREFIX)?;
            Some(format!("{tag}  {}", output::short_revision(&info.revision)))
        })
        .collect()
}

/// The revision that `spec` names: a prefixed revision id, a full reference name, or the short
/// name of a branch or a tag (branches first).
pub(crate) fn find_revision(refs: &[RefInfo], spec: &str) -> Result<Digest> {
    if let Ok(digest) = spec.parse::<Digest>() {
        return Ok(digest);
    }
    let candidates = [
        spec.to_owned(),
        format!("{HEAD_PREFIX}{spec}"),
        format!("{TAG_PREFIX}{spec}"),
    ];
    candidates
        .iter()
        .find_map(|full| refs.iter().find(|info| &info.name == full))
        .map(|info| info.revision)
        .ok_or_else(|| anyhow!("no branch, tag or revision named {spec}"))
}

/// The answer of `model visibility`.
pub(crate) fn visibility_line(namespace: &str, name: &str, visibility: &str) -> String {
    format!("{namespace}/{name} is now {visibility}")
}

/// The answer of `model rm`, with the restore deadline.
pub(crate) fn deleted_message(done: &LifecycleResponse) -> String {
    let until = done.restorable_until.as_deref().unwrap_or(UNKNOWN_TIME);
    format!(
        "deleted {}/{}; restore it with `kipu model restore` until {until}",
        done.namespace, done.name
    )
}

/// One row of `model deleted`: `NS/NAME  deleted AT  restorable until DEADLINE`.
pub(crate) fn deleted_line(model: &LifecycleResponse) -> String {
    let at = model.deleted_at.as_deref().unwrap_or(UNKNOWN_TIME);
    let until = model.restorable_until.as_deref().unwrap_or(UNKNOWN_TIME);
    format!(
        "{}/{}  deleted {at}  restorable until {until}",
        model.namespace, model.name
    )
}

/// What a purge preview or a purge reports: digest, size, repositories and the hidden count.
/// A preview ends by saying how to remove the bytes.
pub(crate) fn purge_text(report: &PurgeResponse, confirmed: bool) -> String {
    let head = if confirmed { "removed" } else { "would remove" };
    let size = output::human_bytes(report.size);
    let repositories = match report.repositories.as_slice() {
        [] => "none visible to you".to_owned(),
        names => names.join(", "),
    };
    let mut text = format!(
        "{head} {} ({size})\nrepositories: {repositories}\nhidden repositories: {}",
        report.blake3, report.hidden_repositories
    );
    if !confirmed {
        text.push_str("\npreview only, pass --yes to remove the bytes");
    }
    text
}
