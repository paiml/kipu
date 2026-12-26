// SPDX-License-Identifier: Apache-2.0
//! The card editor in the browser: `GET` and `POST /models/{ns}/{name}/edit` on the default branch.
//!
//! The page starts from the saved `README.md`, in form mode or, with `?mode=source`, as the whole
//! text. A post either previews the draft, which renders the page with the card as the model page
//! shows it, or saves it: the file is composed, stored and committed as the new `README.md`. A value
//! that cannot be saved answers 422 with everything typed, and a branch that moved answers 409 with
//! a notice, so the text can be copied before the page is reloaded.

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use kipu_core::access::Action;
use kipu_core::card::edit::apply_fields;
use kipu_core::card::parse_card;
use kipu_core::manifest::Mode;
use kipu_core::urls;
use kipu_core::wire::{Change, ChangeOp, CommitBody};
use kipu_core::wire_card::{CardDraft, CardFields, CardPreview, CardProblem, DraftMode};
use kipu_core::Digest;
use kipu_meta::Repo;
use kipu_web::card_editor::{card_editor_page, CardEditorView};
use serde_json::Value;

use crate::auth::{Auth, Principal};
use crate::card_data::CARD_PATH;
use crate::card_draft::{compose, current, head_of, Current, DraftError};
use crate::card_preview::preview;
use crate::commit::{commit_as, Reject};
use crate::http::{respond_problem, see_other_with_cookies};
use crate::model_pages::{render, with_header, RepoPage};
use crate::models::default_head;
use crate::problem::ProblemKind;
use crate::repo_auth::{authorize, Refusal};
use crate::settings::{browser_post_up_to, internal_failure};
use crate::state::AppState;
use crate::stored_bytes::store_bytes;
use crate::tokens::Fields;

/// Largest form the editor reads: a card of 1 MiB with its escapes, and the other fields.
const FORM_LIMIT: usize = 4 * 1024 * 1024;
const MOVED_NOTICE: &str =
    "Someone else changed this model while you were editing. Copy your text, then reload the page.";
const FRONT_MATTER_NOTICE: &str =
    "This front matter cannot be edited with the form. Edit the file as text instead.";
const NOT_FOUND_HEAD: &str = "That revision is not in this model. Reload the page.";
const SAVED_TOO_LARGE: &str = "The saved card is larger than 1 MiB, so it cannot be edited here.";
const EXPECTED_HEAD: &str = "expected_head";
const MESSAGE: &str = "message";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/models/{ns}/{name}/edit", get(edit_page).post(submit))
}

/// What every page of the editor needs from the request and the model.
#[derive(Clone, Copy)]
struct Ctx<'a> {
    state: &'a AppState,
    auth: &'a Auth,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    repo: &'a Repo,
}

/// A signed-in POST of the editor: the draft and commit message the form carried.
struct Post<'a> {
    ctx: Ctx<'a>,
    principal: &'a Principal,
    draft: &'a CardDraft,
    message: &'a str,
    save: bool,
}

/// What the editor page shows besides the request: the draft, the heading, the message and the
/// state of the save.
struct Editor<'a> {
    draft: &'a CardDraft,
    is_new: bool,
    message: &'a str,
    notice: Option<&'a str>,
    problems: &'a [CardProblem],
    preview: Option<&'a CardPreview>,
}

/// `GET /models/{ns}/{name}/edit`: the saved card, in form mode or as text with `?mode=source`.
async fn edit_page(page: RepoPage) -> Response {
    if let Err(response) = page.require_writer() {
        return response;
    }
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        ..
    } = page;
    let want_source = uri
        .query()
        .is_some_and(|query| query.split('&').any(|pair| pair == "mode=source"));
    let head = default_head(&state, &repo).await;
    let saved = match current(&state, &repo, head).await {
        Ok(saved) => saved,
        Err(DraftError::Problems(_)) => {
            return respond_problem(
                &state,
                uri.path(),
                &headers,
                ProblemKind::InvalidRequest,
                SAVED_TOO_LARGE,
            )
        }
        Err(_) => return internal_failure(&state, &uri, &headers),
    };
    let (draft, notice) = starting_draft(&saved, want_source);
    let ctx = Ctx {
        state: &state,
        auth: &auth,
        uri: &uri,
        headers: &headers,
        repo: &repo,
    };
    let editor = Editor {
        draft: &draft,
        is_new: !saved.exists,
        message: default_message(!saved.exists),
        notice,
        problems: &[],
        preview: None,
    };
    editor_response(&ctx, StatusCode::OK, &editor).await
}

/// The draft a page starts from. Source mode is chosen when asked for, or when the form cannot
/// edit the front matter of the saved file, which then comes with a notice.
fn starting_draft(saved: &Current, want_source: bool) -> (CardDraft, Option<&'static str>) {
    let card = parse_card(&saved.text);
    let fields = CardFields::from(&card.meta);
    let editable = apply_fields(&saved.text, &fields, &card.body).is_ok();
    let expected_head = saved.head.map(|head| head.to_string());
    if want_source || !editable {
        let notice = (!want_source).then_some(FRONT_MATTER_NOTICE);
        let draft = CardDraft {
            mode: DraftMode::Source,
            expected_head,
            text: saved.text.clone(),
            ..CardDraft::default()
        };
        return (draft, notice);
    }
    let draft = CardDraft {
        mode: DraftMode::Form,
        expected_head,
        fields,
        body: card.body,
        text: String::new(),
    };
    (draft, None)
}

/// `POST /models/{ns}/{name}/edit`: preview or save the draft the form carries.
async fn submit(
    State(state): State<AppState>,
    Path((namespace, name)): Path<(String, String)>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let auth = parts
        .extensions
        .get::<Auth>()
        .cloned()
        .unwrap_or(Auth(None));
    let (principal, fields) = match browser_post_up_to(
        &state,
        &auth,
        (&parts.uri, &parts.headers),
        body,
        FORM_LIMIT,
    )
    .await
    {
        Ok(posted) => posted,
        Err(response) => return response,
    };
    let auth = Auth(Some(principal.clone()));
    let repo = match authorize(&state, &auth, &namespace, &name, Action::Push).await {
        Ok(repo) => repo,
        Err(refusal) => {
            return respond_problem(
                &state,
                parts.uri.path(),
                &parts.headers,
                refusal.kind,
                refusal.detail,
            )
        }
    };
    let draft = draft_of_form(&fields);
    let post = Post {
        ctx: Ctx {
            state: &state,
            auth: &auth,
            uri: &parts.uri,
            headers: &parts.headers,
            repo: &repo,
        },
        principal: &principal,
        draft: &draft,
        message: fields.get(MESSAGE).unwrap_or_default().trim(),
        save: fields.get("action") == Some("save"),
    };
    dispatch(&post).await
}

/// The draft that a submitted form describes. A missing field is an empty value.
fn draft_of_form(fields: &Fields) -> CardDraft {
    let text = |name: &str| fields.get(name).unwrap_or_default().to_owned();
    let list = |name: &str| -> Vec<String> {
        fields
            .get(name)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    CardDraft {
        mode: if fields.get("mode") == Some("source") {
            DraftMode::Source
        } else {
            DraftMode::Form
        },
        expected_head: fields.get(EXPECTED_HEAD).map(str::to_owned),
        fields: CardFields {
            license: text("license"),
            license_name: text("license_name"),
            license_link: text("license_link"),
            pipeline_tag: text("pipeline_tag"),
            library_name: text("library_name"),
            language: list("language"),
            tags: list("tags"),
            base_model: list("base_model"),
            datasets: list("datasets"),
            metrics: list("metrics"),
        },
        body: text("body"),
        text: text("text"),
    }
}

/// Preview or save, once the saved file at the draft's revision has been read.
async fn dispatch(post: &Post<'_>) -> Response {
    match read_saved(post.ctx.state, post.ctx.repo, post.draft).await {
        Ok(saved) if post.save => save(post, &saved).await,
        Ok(saved) => preview_page(post, !saved.exists).await,
        Err(err) => {
            let is_new = matches!(head_of(post.draft), Ok(None));
            refused(post, is_new, err).await
        }
    }
}

async fn read_saved(
    state: &AppState,
    repo: &Repo,
    draft: &CardDraft,
) -> Result<Current, DraftError> {
    current(state, repo, head_of(draft)?).await
}

/// The page again with the preview of the draft, for a Preview press or a script request.
async fn preview_page(post: &Post<'_>, is_new: bool) -> Response {
    match preview(post.ctx.state, post.ctx.repo, post.draft).await {
        Ok(card) => {
            let message = shown_message(post.message, is_new);
            let editor = Editor {
                draft: post.draft,
                is_new,
                message: &message,
                notice: None,
                problems: &[],
                preview: Some(&card),
            };
            editor_response(&post.ctx, StatusCode::OK, &editor).await
        }
        Err(err) => refused(post, is_new, err).await,
    }
}

/// Compose the draft and commit it as the new `README.md`, unless the text is unchanged.
async fn save(post: &Post<'_>, saved: &Current) -> Response {
    let text = match compose(post.ctx.state, post.ctx.repo, post.draft).await {
        Ok(text) => text,
        Err(err) => return refused(post, !saved.exists, err).await,
    };
    if !changes(saved, &text) {
        return see_other_model(post.ctx.repo);
    }
    match commit_card(post, saved, text).await {
        Ok(()) => see_other_model(post.ctx.repo),
        Err(reject) => reject_response(post, !saved.exists, reject).await,
    }
}

/// Whether `text` differs from the saved file. A file that does not exist and an empty text are
/// the same, so nothing is committed.
fn changes(saved: &Current, text: &str) -> bool {
    if saved.exists {
        saved.text != text
    } else {
        !text.is_empty()
    }
}

/// Store `text` and commit it as the new `README.md` of the default branch, keeping the mode of
/// the file it replaces.
async fn commit_card(post: &Post<'_>, saved: &Current, text: String) -> Result<(), Reject> {
    let repo = post.ctx.repo;
    let mode = file_mode(post.ctx.state, repo, saved.head).await?;
    let blake3 = store_bytes(post.ctx.state, repo, text.into_bytes()).await?;
    let body = CommitBody {
        ref_name: format!("refs/heads/{}", repo.default_branch),
        expected_head: saved.head,
        manifest: Value::Null,
        changes: vec![Change {
            op: ChangeOp::Put,
            path: CARD_PATH.to_owned(),
            blake3: Some(blake3.hex()),
            mode: Some(mode),
        }],
        message: Some(shown_message(post.message, !saved.exists)),
        signatures: Vec::new(),
    };
    commit_as(post.ctx.state, repo, post.principal, body)
        .await
        .map(|_| ())
}

/// The mode of `README.md` at `head`. A file that does not exist yet is a plain file.
async fn file_mode(state: &AppState, repo: &Repo, head: Option<Digest>) -> Result<Mode, Reject> {
    let Some(head) = head else {
        return Ok(Mode::File);
    };
    let entries = state
        .meta
        .list_entries(repo.id, head)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "reading the card's mode failed");
            Reject::from(Refusal::internal())
        })?;
    let executable = entries
        .iter()
        .any(|entry| entry.path == CARD_PATH && entry.mode == "exec");
    Ok(if executable { Mode::Exec } else { Mode::File })
}

/// The answer for a commit or a store that was refused.
async fn reject_response(post: &Post<'_>, is_new: bool, reject: Reject) -> Response {
    let ctx = &post.ctx;
    match reject.kind {
        ProblemKind::RefMoved => {
            let message = shown_message(post.message, is_new);
            let editor = Editor {
                draft: post.draft,
                is_new,
                message: &message,
                notice: Some(MOVED_NOTICE),
                problems: &[],
                preview: None,
            };
            editor_response(ctx, StatusCode::CONFLICT, &editor).await
        }
        ProblemKind::InvalidRequest => {
            let problems = DraftError::Problems(vec![CardProblem {
                field: MESSAGE.to_owned(),
                message: reject.detail,
            }]);
            refused(post, is_new, problems).await
        }
        ProblemKind::SignatureRequired => {
            let message = shown_message(post.message, is_new);
            let editor = Editor {
                draft: post.draft,
                is_new,
                message: &message,
                notice: Some(reject.detail.as_str()),
                problems: &[],
                preview: None,
            };
            editor_response(ctx, StatusCode::FORBIDDEN, &editor).await
        }
        kind => respond_problem(ctx.state, ctx.uri.path(), ctx.headers, kind, &reject.detail),
    }
}

/// The page again for a draft that cannot be read or saved: values at their fields with status
/// 422, a revision that is gone as a problem of `expected_head`.
async fn refused(post: &Post<'_>, is_new: bool, err: DraftError) -> Response {
    let (status, problems) = match err {
        DraftError::Problems(problems) => (StatusCode::UNPROCESSABLE_ENTITY, problems),
        DraftError::NotFound => (
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![CardProblem {
                field: EXPECTED_HEAD.to_owned(),
                message: NOT_FOUND_HEAD.to_owned(),
            }],
        ),
        DraftError::Internal => {
            return internal_failure(post.ctx.state, post.ctx.uri, post.ctx.headers)
        }
    };
    let message = shown_message(post.message, is_new);
    let editor = Editor {
        draft: post.draft,
        is_new,
        message: &message,
        notice: None,
        problems: &problems,
        preview: None,
    };
    editor_response(&post.ctx, status, &editor).await
}

/// The editor page with `status`. The CSRF value comes from the caller's session, as on every page.
async fn editor_response(ctx: &Ctx<'_>, status: StatusCode, editor: &Editor<'_>) -> Response {
    let api = format!(
        "/api/v1/models/{}/{}/card/preview",
        ctx.repo.namespace, ctx.repo.name
    );
    let head = default_head(ctx.state, ctx.repo).await;
    with_header(
        ctx.state,
        ctx.auth,
        ctx.repo,
        (&ctx.repo.default_branch, false),
        head,
        |header| {
            render(ctx.auth, ctx.headers, status, |viewer| {
                viewer
                    .map(|viewer| {
                        let view = CardEditorView {
                            draft: editor.draft,
                            is_new: editor.is_new,
                            message: editor.message,
                            csrf: viewer.csrf,
                            notice: editor.notice,
                            problems: editor.problems,
                            preview: editor.preview,
                            api: &api,
                        };
                        card_editor_page(viewer, header, &view).into_string()
                    })
                    .unwrap_or_default()
            })
        },
    )
    .await
}

/// The commit message the form carries, or the default for a new or an existing file.
fn shown_message(typed: &str, is_new: bool) -> String {
    if typed.is_empty() {
        default_message(is_new).to_owned()
    } else {
        typed.to_owned()
    }
}

fn default_message(is_new: bool) -> &'static str {
    if is_new {
        "Create README.md"
    } else {
        "Update README.md"
    }
}

/// The model page, where a saved card is shown.
fn see_other_model(repo: &Repo) -> Response {
    see_other_with_cookies(&urls::model_path(&repo.namespace, &repo.name), &[])
}
