// SPDX-License-Identifier: Apache-2.0
//! Personal data of one account: the JSON export and the erasure step. The account's own
//! "Your data" pages and the administrator's pages both use these two functions.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use kipu_core::timestamp;
use kipu_core::EntityId;
use kipu_meta::{EraseOutcome, MetaError, PersonalData, SigningKey};
use serde_json::{json, Value};

use crate::http::html_response;
use crate::settings::{audit, EMPTY_DETAIL};
use crate::state::AppState;

/// Version of the export layout, written as `format`.
const EXPORT_FORMAT: u32 = 1;

/// The export of account `account` as a JSON attachment, or `None` when there is no such account.
/// The download is audited as `account.export` by `actor`. The body never holds a password hash,
/// a session identifier or a token hash.
pub(crate) async fn export_response(
    state: &AppState,
    account: EntityId,
    actor: &str,
) -> Result<Option<Response>, MetaError> {
    let Some(data) = state.meta.personal_data(account).await? else {
        return Ok(None);
    };
    audit(
        state,
        actor,
        "account.export",
        format!("account:{account}"),
        EMPTY_DETAIL.to_owned(),
    )
    .await?;
    let body =
        serde_json::to_string_pretty(&export_document(&data)).unwrap_or_else(|_| "{}".to_owned());
    let file = attachment_name(&data.account.handle);
    let mut response = html_response(StatusCode::OK, body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(Some(response))
}

/// The erasure of account `account`, done by `actor`. The store decides whether anything blocks
/// it. When the account is erased, the audit event `account.erase` names the account id only, so
/// the old handle, name and email never reach the log.
pub(crate) async fn erase(
    state: &AppState,
    account: EntityId,
    actor: &str,
) -> Result<EraseOutcome, MetaError> {
    let at = timestamp::now_rfc3339();
    let outcome = state.meta.erase_account(account, &at).await?;
    if matches!(outcome, EraseOutcome::Erased(_)) {
        audit(
            state,
            actor,
            "account.erase",
            format!("account:{account}"),
            EMPTY_DETAIL.to_owned(),
        )
        .await?;
    }
    Ok(outcome)
}

/// The export document: one key per kind of record, with `format` and `exported_at` first.
fn export_document(data: &PersonalData) -> Value {
    let mut doc = json!({
        "format": EXPORT_FORMAT,
        "exported_at": timestamp::now_rfc3339(),
        "account": {
            "id": data.account.id.to_string(),
            "handle": data.account.handle,
            "display_name": data.account.display_name,
            "email": data.account.email,
            "instance_admin": data.account.instance_admin,
            "state": data.account.state.as_str(),
            "created_at": data.account.created_at,
        },
    });
    if let (Value::Object(base), Value::Object(extra)) = (&mut doc, holdings_document(data)) {
        base.extend(extra);
    }
    doc
}

/// The records that the account holds: sessions, tokens, keys, external sign-ins, memberships, models, revisions
/// and audit events.
fn holdings_document(data: &PersonalData) -> Value {
    json!({
        "sessions": rows(&data.sessions, |s| json!({
            "ip": s.ip,
            "user_agent": s.user_agent,
            "created_at": s.created_at,
            "expires_at": s.expires_at,
        })),
        "tokens": rows(&data.tokens, |t| json!({
            "id": t.id.to_string(),
            "name": t.name,
            "owner": t.owner_id,
            "scopes": t.scopes,
            "namespaces": t.namespaces,
            "created_at": t.created_at,
            "expires_at": t.expires_at,
            "last_used_at": t.last_used_at,
        })),
        "signing_keys": rows(&data.keys, key_json),
        "external_sign_ins": rows(&data.identities, |i| json!({
            "issuer": i.issuer,
            "subject": i.subject,
            "label": i.label,
            "linked_at": i.linked_at,
            "last_used_at": i.last_used_at,
        })),
        "organizations": rows(&data.organizations, |(org, role)| json!({
            "organization": org,
            "role": role.as_str(),
        })),
        "teams": rows(&data.teams, |(org, name)| json!({
            "organization": org,
            "team": name,
        })),
        "invitations": rows(&data.invitations, |(org, role)| json!({
            "organization": org,
            "role": role.as_str(),
        })),
        "roles": rows(&data.grants, |(repo, role)| json!({
            "repo": repo,
            "role": role.as_str(),
        })),
        "models": rows(&data.repos, |r| json!({
            "name": r.name,
            "state": r.state,
        })),
        "revisions": rows(&data.revisions, |r| json!({
            "repo": r.repo,
            "revision": r.revision,
            "created_at": r.created_at,
        })),
        "audit_events": rows(&data.audit, |e| json!({
            "at": e.at,
            "actor": e.actor,
            "action": e.action,
            "target": e.target,
            "detail": e.detail,
            "ip": e.ip,
        })),
    })
}

/// One signing key without its public key text, with the kind and id of its owner.
fn key_json(key: &SigningKey) -> Value {
    json!({
        "id": key.id.to_string(),
        "name": key.name,
        "owner_kind": key.owner.kind(),
        "owner": key.owner.id().to_string(),
        "fingerprint": key.fingerprint,
        "created_at": key.created_at,
        "revoked_at": key.revoked_at,
    })
}

/// Every item of a list as a JSON value, in order.
fn rows<T>(items: &[T], row: impl Fn(&T) -> Value) -> Value {
    Value::Array(items.iter().map(row).collect())
}

/// The attachment file name for an account handle. Anything but ASCII letters, digits, `-`,
/// `_` and `.` is dropped, so the header stays simple.
fn attachment_name(handle: &str) -> String {
    let safe: String = handle
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    format!("kipu-{safe}.json")
}
