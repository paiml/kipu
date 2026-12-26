// SPDX-License-Identifier: Apache-2.0
//! Route table: the home page, the health check, static files, the unlock and setup flow, sign-in
//! and sign-out, and the fallback for unknown paths.

use std::sync::Arc;

use axum::extract::{Form, Path, Request, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::middleware::{from_fn, from_fn_with_state, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kipu_meta::MetaError;
use kipu_web::notices::with_notices;
use kipu_web::{assets, design, pages};
use serde_json::{json, Value};

use crate::admin;
use crate::auth::authenticate;
use crate::csrf;
use crate::gate::setup_gate;
use crate::http::{html_response, html_with_cookie, respond_problem, see_other_clearing_csrf};
use crate::login;
use crate::problem::ProblemKind;
use crate::security::security_headers;
use crate::settings;
use crate::setup::{self, SetupError};
use crate::state::AppState;
use crate::tokens;
use crate::validate::{self, FieldError};
use crate::wizard::{self, SetupForm, UnlockForm};

/// Random bytes in each CSRF value.
const CSRF_BYTES: usize = 32;
const NOT_FOUND_DETAIL: &str = "The page you asked for does not exist, or you cannot see it.";
const CSRF_DETAIL: &str = "The form could not be verified. Reload the page and try again.";
const WRONG_TOKEN: &str = "That token is not valid. Copy it again from the server's startup log.";
const HANDLE_TAKEN: &str = "That handle is already taken.";
const SETUP_FAILED: &str = "Setup could not be completed. Check the server log and try again.";

/// The complete router. Layers run outermost first: the request counter, the notices scope,
/// security headers, then the setup gate, then authentication, so authentication never runs while
/// the instance is locked. After authentication, a visitor is turned away when anonymous browsing is
/// off. The notices scope is outside every layer below it, so that the footer
/// also shows on the locked page and on the not-found answer. The request counter is outside all
/// of them, so that it counts every answer.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(crate::explore::home))
        .route("/models", get(crate::explore::models_index))
        .route("/healthz", get(healthz))
        .route("/static/{*path}", get(static_asset))
        .route("/_design", get(design_page))
        .merge(entry_routes())
        .merge(settings::routes())
        .merge(crate::privacy_pages::routes())
        .merge(tokens::routes())
        .merge(admin::routes())
        .merge(crate::models::routes())
        .merge(crate::transfer::routes())
        .merge(crate::commit::routes())
        .merge(crate::browse::routes())
        .merge(crate::model_pages::routes())
        .merge(crate::upload_pages::routes())
        .merge(crate::new_model_pages::routes())
        .merge(crate::settings_pages::routes())
        .merge(crate::refs::routes())
        .merge(crate::signature_api::routes())
        .merge(crate::lifecycle::routes())
        .merge(crate::purge::routes())
        .merge(crate::orgs::routes())
        .merge(crate::org_invites::routes())
        .merge(crate::org_pages::routes())
        .merge(crate::teams::routes())
        .merge(crate::team_pages::routes())
        .merge(crate::access_api::routes())
        .merge(crate::access_pages::routes())
        .merge(crate::jobs_api::routes())
        .merge(crate::job_pages::routes())
        .merge(crate::keys_api::routes())
        .merge(crate::key_pages::routes())
        .merge(crate::card_preview::routes())
        .merge(crate::card_edit_pages::routes())
        .merge(crate::oidc_pages::routes(&state))
        .merge(crate::compat::routes())
        .fallback(fallback)
        .layer(from_fn_with_state(
            state.clone(),
            crate::api_csrf::require_csrf_for_sessions,
        ))
        .layer(from_fn_with_state(
            state.clone(),
            crate::instance_access::require_sign_in,
        ))
        .layer(from_fn_with_state(state.clone(), authenticate))
        .layer(from_fn_with_state(
            state.clone(),
            crate::protocol::check_protocol,
        ))
        .layer(from_fn_with_state(state.clone(), setup_gate))
        .layer(from_fn(security_headers))
        .layer(from_fn_with_state(state.clone(), notices_scope))
        .layer(from_fn_with_state(
            state.clone(),
            crate::metrics::count_requests,
        ))
        .with_state(state)
}

/// The ways in: first-run setup, signing in and signing out.
fn entry_routes() -> Router<AppState> {
    Router::new()
        .route("/unlock", get(unlock_form).post(unlock_submit))
        .route("/setup", post(setup_submit))
        .route("/login", get(login::login_form).post(login::login_submit))
        .route("/logout", post(login::logout))
}

/// Run the rest of the request inside the notices scope, so that every page rendered for it,
/// error pages included, shows the links that the operator configured.
async fn notices_scope(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut notices = state.config.notices.clone();
    notices.sign_in_service = state.config.oidc.as_ref().map(|oidc| oidc.name.clone());
    with_notices(Arc::new(notices), next.run(request)).await
}

/// Liveness: the version and a fixed status, and no other detail.
async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}))
}

/// The component gallery.
async fn design_page() -> Html<String> {
    Html(design::design_gallery().into_string())
}

/// Embedded static files with the content type from the asset table.
async fn static_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    match assets::asset(&path) {
        Some((content_type, bytes)) => static_response(content_type, bytes, &headers),
        None => not_found(&state, &format!("/static/{path}"), &headers),
    }
}

/// Bytes of an embedded file. The files change whenever the binary does, and a stale stylesheet or
/// script behind a fresh page breaks it, so they are never served from a browser's cache without
/// asking: `no-cache` makes the browser revalidate with the `ETag` (a hash of the content), and an
/// unchanged file costs a `304` with no body.
fn static_response(
    content_type: &'static str,
    bytes: &'static [u8],
    request: &HeaderMap,
) -> Response {
    let etag = format!("\"{}\"", blake3::hash(bytes).to_hex());
    let revalidated = request
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|given| given.split(',').any(|candidate| candidate.trim() == etag));
    let headers = [
        (header::ETAG, etag),
        (header::CACHE_CONTROL, "public, no-cache".to_owned()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
    ];
    if revalidated {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    (
        [(header::CONTENT_TYPE, content_type.to_owned())],
        headers,
        bytes.to_vec(),
    )
        .into_response()
}

/// Any path without a route.
async fn fallback(State(state): State<AppState>, headers: HeaderMap, uri: Uri) -> Response {
    not_found(&state, uri.path(), &headers)
}

/// The not-found answer for `path`.
fn not_found(state: &AppState, path: &str, headers: &HeaderMap) -> Response {
    respond_problem(
        state,
        path,
        headers,
        ProblemKind::NotFound,
        NOT_FOUND_DETAIL,
    )
}

/// The CSRF failure answer: forbidden, as JSON or HTML.
fn csrf_failure(state: &AppState, path: &str, headers: &HeaderMap) -> Response {
    respond_problem(state, path, headers, ProblemKind::Forbidden, CSRF_DETAIL)
}

/// `GET /unlock`: the token form, with a fresh CSRF value.
async fn unlock_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.setup.is_complete() {
        return not_found(&state, "/unlock", &headers);
    }
    let csrf = csrf::random_token(CSRF_BYTES);
    html_with_cookie(
        StatusCode::OK,
        pages::unlock_page(None, &csrf).into_string(),
        &csrf,
    )
}

/// `POST /unlock`: check the token and show the wizard, or the token form with an error.
async fn unlock_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<UnlockForm>,
) -> Response {
    if state.setup.is_complete() {
        return not_found(&state, "/unlock", &headers);
    }
    if !csrf::submitted_matches(&headers, form.csrf.as_deref()) {
        return csrf_failure(&state, "/unlock", &headers);
    }
    if !state.setup.token_matches(form.token.as_deref()) {
        return unlock_error(StatusCode::UNAUTHORIZED);
    }
    let token = form.token.unwrap_or_default();
    wizard_response(&state, StatusCode::OK, &token, &[], None)
}

/// The token form again, with the token error, and a fresh CSRF value.
fn unlock_error(status: StatusCode) -> Response {
    let csrf = csrf::random_token(CSRF_BYTES);
    let html = pages::unlock_page(Some(WRONG_TOKEN), &csrf).into_string();
    html_with_cookie(status, html, &csrf)
}

/// The wizard with a fresh CSRF value, carrying `token` in a hidden field.
fn wizard_response(
    state: &AppState,
    status: StatusCode,
    token: &str,
    errors: &[FieldError],
    values: Option<&SetupForm>,
) -> Response {
    let csrf = csrf::random_token(CSRF_BYTES);
    let base = state.config.server.base_url.as_str();
    let html = wizard::page(token, &csrf, errors, base, values);
    html_with_cookie(status, html, &csrf)
}

/// `POST /setup`: check everything, validate the wizard and complete setup.
async fn setup_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    if let Some(refusal) = setup_refusal(&state, &headers, &form) {
        return refusal;
    }
    let _serial = state.setup.serialize().await;
    if state.setup.is_complete() {
        return not_found(&state, "/setup", &headers);
    }
    complete_from_form(&state, &form).await
}

/// The answer for a setup request that must not proceed: finished, forged or without the token.
fn setup_refusal(state: &AppState, headers: &HeaderMap, form: &SetupForm) -> Option<Response> {
    if state.setup.is_complete() {
        Some(not_found(state, "/setup", headers))
    } else if !csrf::submitted_matches(headers, form.csrf.as_deref()) {
        Some(csrf_failure(state, "/setup", headers))
    } else if !state.setup.token_matches(form.token.as_deref()) {
        Some(unlock_error(StatusCode::UNAUTHORIZED))
    } else {
        None
    }
}

/// Validate the form and complete setup, mapping each outcome to a response.
async fn complete_from_form(state: &AppState, form: &SetupForm) -> Response {
    let token = form.token.as_deref().unwrap_or_default();
    let base = state.config.server.base_url.as_str();
    let answers = match validate::answers_from_form(form, base) {
        Ok(answers) => answers,
        Err(errors) => {
            return wizard_response(
                state,
                StatusCode::UNPROCESSABLE_ENTITY,
                token,
                &errors,
                Some(form),
            )
        }
    };
    match setup::complete_setup(state.meta.as_ref(), &state.data_dir, answers).await {
        Ok(()) => {
            state.setup.mark_complete();
            see_other_clearing_csrf("/")
        }
        Err(SetupError::Meta(MetaError::NameTaken)) => {
            let clash = FieldError::new("handle", HANDLE_TAKEN);
            wizard_response(state, StatusCode::CONFLICT, token, &[clash], Some(form))
        }
        Err(err) => {
            tracing::error!(error = %err, "first-run setup failed");
            let page = pages::error_page(500, "Setup failed", SETUP_FAILED).into_string();
            html_response(StatusCode::INTERNAL_SERVER_ERROR, page)
        }
    }
}
