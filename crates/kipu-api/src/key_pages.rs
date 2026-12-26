// SPDX-License-Identifier: Apache-2.0
//! The signing key pages: the keys of the signed-in account under `/settings/keys`, and the keys
//! of an organization under its tab. Every form calls the same functions as the JSON routes in
//! `keys_api`, so a refusal reads the same in both places. A form refused for its values shows
//! the page again with what was typed; a pasted private key is never shown back.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use kipu_core::org_access::OrgAction;
use kipu_core::signing::PublicKey;
use kipu_core::wire_keys::{AddKeyRequest, KeyInfo, KeyList};
use kipu_core::OrgRole;
use kipu_web::keys::{keys_page, KeyForm, KeyRow, KeyScope, KeysView};
use kipu_web::orgs::OrgHeader;

use crate::auth::{Auth, Principal};
use crate::keys_api;
use crate::org_page_parts::{
    failure_page, field, org_path, redirect, signed_in_page, PageRequest, Req,
};
use crate::orgs::{org_for, OrgFailure, READ_SCOPE};
use crate::problem::ProblemKind;
use crate::settings::BrowserPost;
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/keys", get(account_get).post(account_add))
        .route("/settings/keys/{id}/revoke", post(account_revoke))
        .route("/orgs/{org}/keys", get(org_get).post(org_add))
        .route("/orgs/{org}/keys/{id}/revoke", post(org_revoke))
}

/// Whose keys a page lists: the signed-in account, or an organization with what its tab shows.
enum Owner {
    Account,
    Organization {
        handle: String,
        name: String,
        is_owner: bool,
    },
}

/// What a keys page shows beyond its frame.
struct Shown<'a> {
    owner: &'a Owner,
    listed: &'a KeyList,
    can_change: bool,
    form: &'a Form,
    notice: Option<&'a str>,
}

/// The add form: what was typed, and the message for each part the server refused.
#[derive(Default)]
struct Form {
    name: String,
    public_key: String,
    name_error: Option<&'static str>,
    key_error: Option<&'static str>,
    message: Option<&'static str>,
}

impl Form {
    /// The form that a refused request shows again. `None` for a refusal that has no form to show
    /// again, such as a missing scope, which is answered with the problem page.
    fn refused(failure: &OrgFailure, typed: &AddKeyRequest) -> Option<Self> {
        let mut form = Self {
            name: typed.name.clone(),
            public_key: echoed_key(&typed.public_key),
            ..Self::default()
        };
        match failure {
            OrgFailure::Field(error) => match error.field {
                "name" => form.name_error = Some(error.message),
                _ => form.key_error = Some(error.message),
            },
            OrgFailure::Refused(refusal) if matches!(refusal.kind, ProblemKind::NameTaken) => {
                form.message = Some(refusal.detail);
            }
            OrgFailure::Refused(_) => return None,
        }
        Some(form)
    }

    /// The values and messages of the add form, as the keys page takes them.
    fn view(&self) -> KeyForm<'_> {
        KeyForm {
            name: &self.name,
            public_key: &self.public_key,
            name_error: self.name_error,
            key_error: self.key_error,
        }
    }
}

/// The key text to show back. Only a public key is repeated: anything else could be a private key.
fn echoed_key(text: &str) -> String {
    PublicKey::parse(text).map_or_else(|_| String::new(), |_| text.to_owned())
}

/// The add request that a form sent.
fn add_request(post: &BrowserPost) -> AddKeyRequest {
    AddKeyRequest {
        name: field(post, "name"),
        public_key: field(post, "public_key"),
    }
}

/// One key as the page lists it.
fn row_of(key: &KeyInfo) -> KeyRow<'_> {
    KeyRow {
        id: &key.id,
        name: &key.name,
        fingerprint: &key.fingerprint,
        created: &key.created_at,
        revoked: key.revoked_at.as_deref(),
    }
}

/// `GET /settings/keys`: the signed-in account's keys.
async fn account_get(page: PageRequest) -> Response {
    let principal = match page.principal() {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let notice = page.done().notice;
    render_account(
        page.req(),
        &principal,
        StatusCode::OK,
        &Form::default(),
        notice,
    )
    .await
}

/// The account's keys page, with `form` and the optional confirmation.
async fn render_account(
    req: Req<'_>,
    principal: &Principal,
    status: StatusCode,
    form: &Form,
    notice: Option<&str>,
) -> Response {
    let listed = match keys_api::list_keys(req.state, req.auth).await {
        Ok(listed) => listed,
        Err(failure) => return failure_page(req, failure),
    };
    let owner = Owner::Account;
    let shown = Shown {
        owner: &owner,
        listed: &listed,
        can_change: true,
        form,
        notice,
    };
    render_keys(req, principal, status, &shown)
}

/// `POST /settings/keys`: register a public key for the account.
async fn account_add(post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let request = add_request(&post);
    match keys_api::add_key(&post.state, &auth, &request).await {
        Ok(_) => redirect("/settings/keys?done=key-added"),
        Err(failure) => {
            let req = Req::of_post(&post, &auth);
            match Form::refused(&failure, &request) {
                Some(form) => {
                    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
                    render_account(req, &post.principal, unprocessable, &form, None).await
                }
                None => failure_page(req, failure),
            }
        }
    }
}

/// `POST /settings/keys/{id}/revoke`: revoke one of the account's keys.
async fn account_revoke(Path(id): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    match keys_api::revoke_key(&post.state, &auth, &id).await {
        Ok(()) => redirect("/settings/keys?done=key-revoked"),
        Err(failure) => failure_page(Req::of_post(&post, &auth), failure),
    }
}

/// `GET /orgs/{org}/keys`: the organization's keys, for members.
async fn org_get(Path(org): Path<String>, page: PageRequest) -> Response {
    let principal = match page.principal() {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let notice = page.done().notice;
    let form = Form::default();
    render_org(page.req(), &principal, &org, StatusCode::OK, &form, notice).await
}

/// The keys page of `org`, with `form` and the optional confirmation. Members see the keys;
/// owners also see the add form and the revoke buttons.
async fn render_org(
    req: Req<'_>,
    principal: &Principal,
    org: &str,
    status: StatusCode,
    form: &Form,
    notice: Option<&str>,
) -> Response {
    let caller = match org_for(req.state, req.auth, org, READ_SCOPE).await {
        Ok(caller) => caller,
        Err(refusal) => return req.refuse(refusal),
    };
    let listed = match keys_api::list_org_keys(req.state, req.auth, org).await {
        Ok(listed) => listed,
        Err(failure) => return failure_page(req, failure),
    };
    let owner = Owner::Organization {
        handle: caller.org.handle.clone(),
        name: caller.org.profile.display_name.clone(),
        is_owner: caller.role == Some(OrgRole::Owner),
    };
    let can_change = caller.require(OrgAction::EditProfile).is_ok();
    let shown = Shown {
        owner: &owner,
        listed: &listed,
        can_change,
        form,
        notice,
    };
    render_keys(req, principal, status, &shown)
}

/// `POST /orgs/{org}/keys`: register a key for the organization. Owners only.
async fn org_add(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let request = add_request(&post);
    match keys_api::add_org_key(&post.state, &auth, &org, &request).await {
        Ok(_) => redirect(&org_path(&org, "/keys?done=key-added")),
        Err(failure) => {
            let req = Req::of_post(&post, &auth);
            match Form::refused(&failure, &request) {
                Some(form) => {
                    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
                    render_org(req, &post.principal, &org, unprocessable, &form, None).await
                }
                None => failure_page(req, failure),
            }
        }
    }
}

/// `POST /orgs/{org}/keys/{id}/revoke`: revoke a key of the organization. Owners only.
async fn org_revoke(Path((org, id)): Path<(String, String)>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    match keys_api::revoke_org_key(&post.state, &auth, &org, &id).await {
        Ok(()) => redirect(&org_path(&org, "/keys?done=key-revoked")),
        Err(failure) => failure_page(Req::of_post(&post, &auth), failure),
    }
}

/// Builds the page from `shown` and renders it with `status`.
fn render_keys(
    req: Req<'_>,
    principal: &Principal,
    status: StatusCode,
    shown: &Shown<'_>,
) -> Response {
    signed_in_page(req, principal, status, |csrf, viewer| {
        let rows: Vec<KeyRow<'_>> = shown.listed.keys.iter().map(row_of).collect();
        let view = KeysView {
            csrf,
            keys: &rows,
            can_change: shown.can_change,
            form: shown.form.view(),
            notice: shown.notice,
            form_error: shown.form.message,
        };
        let markup = match shown.owner {
            Owner::Account => keys_page(viewer, KeyScope::Account, &view),
            Owner::Organization {
                handle,
                name,
                is_owner,
            } => {
                let header = OrgHeader {
                    handle: handle.as_str(),
                    display_name: Some(name.as_str()),
                    is_owner: *is_owner,
                };
                keys_page(viewer, KeyScope::Organization(&header), &view)
            }
        };
        markup.into_string()
    })
}
