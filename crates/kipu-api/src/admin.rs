// SPDX-License-Identifier: Apache-2.0
//! Instance administration pages: the overview with the instance totals, the users and their
//! roles, and the audit log.
//!
//! Every page is for instance administrators using a browser session. An anonymous browser is
//! sent to sign in, a bearer token and a member of the instance are refused, and each POST
//! checks the CSRF value before it looks at the form. The audit log shows the 200 most recent
//! events, newest first.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_core::EntityId;
use kipu_meta::{Account, AccountState, MetaError, NewAccount};
use kipu_web::account::FormNotice;
use kipu_web::admin::{
    audit_page, overview_page, users_page, AccessView, AuditRow, ExternalSignInView, NewUserValues,
    RetentionView, Standing, StatsView, UserRow,
};
use kipu_web::dates::human_date;
use serde::Deserialize;
use serde_json::json;

use crate::admin_access::change_access;
use crate::admin_data_pages::{data_page, erase_data, export_data};
use crate::admin_roles::change_role;
use crate::auth::{Auth, Principal};
use crate::config::Config;
use crate::csrf;
use crate::http::{html_with_optional_cookie, respond_problem, see_other_with_cookies};
use crate::instance_access::InstanceAccess;
use crate::oidc_settings::NewPeople;
use crate::problem::ProblemKind;
use crate::settings::{
    audit, browser_principal, field_pairs, hash_in_background, internal_failure, no_store,
    store_failure, BrowserPost,
};
use crate::state::AppState;
use crate::validate::{
    is_plain_text, validate_email, validate_handle, validate_password_policy, FieldError,
};

/// Most events shown on the audit page in one answer.
const AUDIT_LIMIT: u32 = 200;
/// Most accounts shown on the users page in one answer.
pub(crate) const USER_LIMIT: u32 = 1000;
/// Most characters in a display name, as on the account page.
const MAX_DISPLAY_NAME_CHARS: usize = 100;
const NOT_ADMIN_DETAIL: &str = "Only instance administrators can use the administration pages.";
const DISPLAY_NAME_MESSAGE: &str = "Use at most 100 characters, without control characters.";
const HANDLE_TAKEN: &str = "That handle is already taken.";

/// Routes for the administrator pages.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin", get(overview))
        .route("/admin/settings", post(crate::admin_settings::save))
        .route("/admin/users", get(users).post(add_user))
        .route("/admin/users/{handle}/admin", post(change_role))
        .route("/admin/users/{handle}/access", post(change_access))
        .route("/admin/users/{handle}/data", get(data_page))
        .route("/admin/users/{handle}/data/export", get(export_data))
        .route("/admin/users/{handle}/data/erase", post(erase_data))
        .route("/admin/audit", get(audit_log))
        .route("/admin/storage", get(crate::admin_storage::storage))
        .layer(from_fn(no_store))
}

/// The signed-in administrator behind a request. Anyone else is answered here.
pub(crate) fn admin_principal(
    state: &AppState,
    auth: &Auth,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let principal = browser_principal(state, auth, uri, headers)?;
    if principal.account.instance_admin {
        return Ok(principal);
    }
    Err(respond_problem(
        state,
        uri.path(),
        headers,
        ProblemKind::Forbidden,
        NOT_ADMIN_DETAIL,
    ))
}

/// Query of the overview: `saved=1` after the access settings were stored.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct OverviewQuery {
    saved: Option<String>,
}

/// `GET /admin`: the instance totals and the access settings.
pub(crate) async fn overview(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(query): Query<OverviewQuery>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match admin_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let totals = match state.meta.system_stats().await {
        Ok(totals) => totals,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let access = match InstanceAccess::load(state.meta.as_ref()).await {
        Ok(access) => access,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let view = StatsView {
        models: totals.models,
        deleted_models: totals.deleted_models,
        revisions: totals.revisions,
        files: totals.blobs,
        storage_bytes: totals.blob_bytes,
        users: totals.accounts,
        admins: totals.admins,
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let retention = retention_view(&state.config);
    let external = external_sign_in(&state.config);
    let html = overview_page(
        &principal.viewer(&csrf),
        &view,
        AccessView {
            anonymous: access.anonymous,
            default_visibility: access.default_visibility,
            saved: query.saved.as_deref() == Some("1"),
        },
        &retention,
        external.as_ref(),
    )
    .into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}

/// The external sign-in service of the overview, when `[oidc]` is configured.
fn external_sign_in(config: &Config) -> Option<ExternalSignInView<'_>> {
    config.oidc.as_ref().map(|oidc| ExternalSignInView {
        name: &oidc.name,
        issuer: &oidc.issuer,
        creates_accounts: oidc.accounts == NewPeople::Create,
    })
}

/// The retention and notice values of the overview panel, read from the configuration.
fn retention_view(config: &Config) -> RetentionView<'_> {
    RetentionView {
        session_days: u32::try_from(config.retention.session_days).unwrap_or_default(),
        audit_days: u32::try_from(config.retention.audit_days).unwrap_or_default(),
        privacy_url: config.notices.privacy_url.as_deref(),
        terms_url: config.notices.terms_url.as_deref(),
        abuse_contact: config.notices.abuse_contact.as_deref(),
    }
}

/// Query of the users page: the handle a redirect after a change names, or the erasure flag.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct UsersQuery {
    added: Option<String>,
    changed: Option<String>,
    access: Option<String>,
    erased: Option<String>,
}

/// `GET /admin/users`: the add-user form and the accounts.
pub(crate) async fn users(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(query): Query<UsersQuery>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match admin_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let accounts = match state.meta.list_accounts(USER_LIMIT).await {
        Ok(accounts) => accounts,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let flash = flash_of(&query, &accounts);
    let notice = FormNotice {
        success: flash.as_deref(),
        errors: &[],
    };
    users_response(
        &principal,
        &headers,
        (StatusCode::OK, &accounts),
        &NewUserValues::default(),
        &notice,
    )
}

/// What a redirect after a change tells the administrator, worked out from the stored accounts
/// so that nothing from the address is ever shown.
fn flash_of(query: &UsersQuery, accounts: &[Account]) -> Option<String> {
    if query.erased.as_deref() == Some("1") {
        return Some("The account was erased.".to_owned());
    }
    let find = |handle: &Option<String>| {
        let handle = handle.as_deref()?;
        accounts.iter().find(|account| account.handle == handle)
    };
    if let Some(account) = find(&query.added) {
        return Some(format!("User {} was added.", account.handle));
    }
    if let Some(account) = find(&query.access) {
        let suspended = account.state == AccountState::Suspended;
        return Some(if suspended {
            format!(
                "{} is suspended. Their sessions and API tokens are deleted.",
                account.handle
            )
        } else {
            format!("{} can log in again.", account.handle)
        });
    }
    let account = find(&query.changed)?;
    Some(if account.instance_admin {
        format!("{} is now an administrator.", account.handle)
    } else {
        format!("{} is no longer an administrator.", account.handle)
    })
}

/// The users page with `status`, the accounts, the form values and the notice.
pub(crate) fn users_response(
    principal: &Principal,
    headers: &HeaderMap,
    (status, accounts): (StatusCode, &[Account]),
    values: &NewUserValues<'_>,
    notice: &FormNotice<'_>,
) -> Response {
    let dates: Vec<String> = accounts
        .iter()
        .map(|account| human_date(&account.created_at))
        .collect();
    let rows: Vec<UserRow<'_>> = accounts
        .iter()
        .zip(&dates)
        .map(|(account, created)| UserRow {
            handle: &account.handle,
            display_name: &account.display_name,
            email: &account.email,
            admin: account.instance_admin,
            created,
            is_self: account.id == principal.account.id,
            standing: match account.state {
                AccountState::Active => Standing::Active,
                AccountState::Suspended => Standing::Suspended,
                AccountState::Erased => Standing::Erased,
            },
        })
        .collect();
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let html = users_page(&principal.viewer(&csrf), &rows, values, notice).into_string();
    html_with_optional_cookie(status, html, set_cookie)
}

/// The new account as the form describes it, once every value passed.
struct ValidUser {
    handle: String,
    display_name: String,
    email: String,
    password: String,
    admin: bool,
}

/// Check the add-user form; every problem is reported at once.
fn check_new_user(fields: &crate::tokens::Fields) -> Result<ValidUser, Vec<FieldError>> {
    let handle = validate_handle(fields.get("handle").unwrap_or_default());
    let email = validate_email(fields.get("email").unwrap_or_default());
    let password = fields.get("password").unwrap_or_default();
    let policy = validate_password_policy(password);
    let name = fields.get("display_name").unwrap_or_default().trim();
    let name_ok = name.chars().count() <= MAX_DISPLAY_NAME_CHARS && is_plain_text(name);
    let mut errors: Vec<FieldError> = Vec::new();
    errors.extend(handle.as_ref().err().cloned());
    errors.extend(email.as_ref().err().cloned());
    errors.extend(policy.err());
    if !name_ok {
        errors.push(FieldError::new("display_name", DISPLAY_NAME_MESSAGE));
    }
    match (handle, email) {
        (Ok(handle), Ok(email)) if errors.is_empty() => Ok(ValidUser {
            display_name: if name.is_empty() {
                handle.clone()
            } else {
                name.to_owned()
            },
            handle,
            email,
            password: password.to_owned(),
            admin: fields.get("admin").is_some(),
        }),
        _ => Err(errors),
    }
}

/// A form post from an administrator, or the page that refuses anyone else.
pub(crate) fn require_admin(post: BrowserPost) -> Result<BrowserPost, Response> {
    if post.principal.account.instance_admin {
        Ok(post)
    } else {
        Err(forbidden(&post.state, &post.uri, &post.headers))
    }
}

/// `POST /admin/users`: add an account. Invalid values and a taken handle show the form again
/// as typed, without the password; a new account redirects to the list.
pub(crate) async fn add_user(post: BrowserPost) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let BrowserPost {
        state,
        principal,
        fields,
        uri,
        headers,
    } = post;
    match check_new_user(&fields) {
        Ok(user) => create_user(&state, &principal, (&uri, &headers), &user).await,
        Err(errors) => {
            let pairs = field_pairs(&errors);
            let values = values_of(&fields);
            let status = StatusCode::UNPROCESSABLE_ENTITY;
            typed_again(&state, &principal, &headers, &values, status, &pairs).await
        }
    }
}

pub(crate) fn forbidden(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response {
    respond_problem(
        state,
        uri.path(),
        headers,
        ProblemKind::Forbidden,
        NOT_ADMIN_DETAIL,
    )
}

/// The form values as typed. The password is never among them.
fn values_of(fields: &crate::tokens::Fields) -> NewUserValues<'_> {
    NewUserValues {
        handle: fields.get("handle").unwrap_or_default(),
        display_name: fields.get("display_name").unwrap_or_default(),
        email: fields.get("email").unwrap_or_default(),
        admin: fields.get("admin").is_some(),
    }
}

/// The users page again with the form as typed and `errors`.
async fn typed_again(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    values: &NewUserValues<'_>,
    status: StatusCode,
    errors: &[(&str, &str)],
) -> Response {
    let accounts = state
        .meta
        .list_accounts(USER_LIMIT)
        .await
        .unwrap_or_default();
    let notice = FormNotice {
        success: None,
        errors,
    };
    users_response(principal, headers, (status, &accounts), values, &notice)
}

/// Store a valid new account, record it in the audit log and go back to the list.
async fn create_user(
    state: &AppState,
    principal: &Principal,
    (uri, headers): (&Uri, &HeaderMap),
    user: &ValidUser,
) -> Response {
    let Some(password_hash) = hash_in_background(user.password.clone()).await else {
        return internal_failure(state, uri, headers);
    };
    let new = NewAccount {
        handle: user.handle.clone(),
        display_name: user.display_name.clone(),
        email: user.email.clone(),
        password_hash,
        instance_admin: user.admin,
    };
    match state.meta.create_account(new).await {
        Ok(account) => {
            let detail = json!({"handle": account.handle, "admin": account.instance_admin});
            record(
                state,
                principal,
                "user.create",
                account.id,
                detail.to_string(),
            )
            .await;
            see_other_with_cookies(&format!("/admin/users?added={}", account.handle), &[])
        }
        Err(MetaError::NameTaken) => {
            let taken = [("handle", HANDLE_TAKEN)];
            let values = NewUserValues {
                handle: &user.handle,
                display_name: &user.display_name,
                email: &user.email,
                admin: user.admin,
            };
            typed_again(
                state,
                principal,
                headers,
                &values,
                StatusCode::CONFLICT,
                &taken,
            )
            .await
        }
        Err(err) => store_failure(state, uri, headers, &err),
    }
}

/// Append an audit event for an account the administrator acted on.
pub(crate) async fn record(
    state: &AppState,
    principal: &Principal,
    action: &str,
    target: EntityId,
    detail: String,
) {
    let actor = principal.account.id.to_string();
    if let Err(err) = audit(state, &actor, action, format!("account:{target}"), detail).await {
        tracing::error!(error = %err, action, "audit write failed");
    }
}

/// `GET /admin/audit`: the 200 most recent audit events, newest first. There is no pagination yet.
pub(crate) async fn audit_log(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match admin_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let events = match state.meta.list_audit(AUDIT_LIMIT).await {
        Ok(events) => events,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let rows: Vec<AuditRow<'_>> = events
        .iter()
        .map(|event| AuditRow {
            at: &event.at,
            actor: &event.actor,
            action: &event.action,
            target: &event.target,
            detail: &event.detail,
            ip: event.ip.as_deref(),
        })
        .collect();
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let html = audit_page(&principal.viewer(&csrf), &rows).into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}
