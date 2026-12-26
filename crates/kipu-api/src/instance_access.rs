// SPDX-License-Identifier: Apache-2.0
//! The two access settings of the whole instance: whether visitors may browse without signing in,
//! and the visibility of a new model when its creator names none.
//!
//! [`require_sign_in`] enforces the first one in one place, before any route runs, so that pages,
//! the API, search, downloads and the `/hf` routes cannot differ. The setting is read for each
//! anonymous request, so a change works at once.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kipu_core::Visibility;
use kipu_meta::{MetaError, MetadataStore};

use crate::auth::{require_signed_in, with_bearer_challenge, Auth};
use crate::compat::{is_hf_path, HfError};
use crate::http::respond_problem;
use crate::models::CREATABLE;
use crate::problem::ProblemKind;
use crate::state::AppState;

/// Settings key of anonymous browsing. The key `anonymous_access`, which older databases hold, is
/// not read: it was stored without ever having an effect, so its value is not a decision to close
/// the instance.
const BROWSING_KEY: &str = "anonymous_browsing";
/// Settings key of the visibility of new models.
const VISIBILITY_KEY: &str = "default_visibility";
const ON: &str = "on";
const OFF: &str = "off";
const INTERNAL_DETAIL: &str = "The server could not check who may browse. Try again later.";

/// The access settings of the instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InstanceAccess {
    /// Whether people who are not signed in may browse public models.
    pub(crate) anonymous: bool,
    /// Visibility of a new model when none is named.
    pub(crate) default_visibility: Visibility,
}

impl InstanceAccess {
    /// The stored settings.
    pub(crate) async fn load(meta: &dyn MetadataStore) -> Result<Self, MetaError> {
        Ok(Self {
            anonymous: anonymous_may_browse(meta).await?,
            default_visibility: default_visibility(meta).await?,
        })
    }

    /// Store both settings.
    pub(crate) async fn store(self, meta: &dyn MetadataStore) -> Result<(), MetaError> {
        let browsing = if self.anonymous { ON } else { OFF };
        meta.set_setting(BROWSING_KEY, browsing).await?;
        meta.set_setting(VISIBILITY_KEY, self.default_visibility.as_str())
            .await
    }
}

/// Whether visitors may browse. They may when nothing is stored; any stored value other than `on`
/// closes the instance.
async fn anonymous_may_browse(meta: &dyn MetadataStore) -> Result<bool, MetaError> {
    let stored = meta.get_setting(BROWSING_KEY).await?;
    Ok(stored.is_none_or(|value| value == ON))
}

/// The visibility of a new model when none is named. Private when nothing is stored, or when the
/// stored level is one that a model cannot be created with.
pub(crate) async fn default_visibility(meta: &dyn MetadataStore) -> Result<Visibility, MetaError> {
    let stored = meta.get_setting(VISIBILITY_KEY).await?;
    Ok(stored
        .and_then(|text| text.parse::<Visibility>().ok())
        .filter(|level| CREATABLE.contains(level))
        .unwrap_or(Visibility::Private))
}

/// Middleware: when anonymous browsing is off, refuse every request without a signed-in caller,
/// except for the paths that signing in needs. A failure to read the setting refuses too.
pub(crate) async fn require_sign_in(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let signed_in = matches!(request.extensions().get::<Auth>(), Some(Auth(Some(_))));
    if signed_in || !state.setup.is_complete() || is_open(request.uri().path()) {
        return next.run(request).await;
    }
    match anonymous_may_browse(state.meta.as_ref()).await {
        Ok(true) => next.run(request).await,
        Ok(false) => sign_in_first(&state, request.uri(), request.headers()),
        Err(err) => {
            tracing::error!(error = %err, "reading the anonymous browsing setting failed");
            unreadable(&state, request.uri().path(), request.headers())
        }
    }
}

/// Paths that answer everybody: signing in and out, the health check and the static files.
fn is_open(path: &str) -> bool {
    matches!(
        path,
        "/healthz" | "/login" | "/login/oidc" | "/login/oidc/callback" | "/logout"
    ) || path.starts_with("/static/")
}

/// The answer to a visitor of a closed instance: browsers go to the sign-in page and come back,
/// and everything else gets a 401. It is the same whether or not the address exists.
fn sign_in_first(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response {
    if is_hf_path(uri.path()) {
        return with_bearer_challenge(HfError::sign_in_required().into_response());
    }
    let target = uri.path_and_query().map_or(uri.path(), |pq| pq.as_str());
    match require_signed_in(&Auth(None), target, headers, state) {
        Err(response) => response,
        Ok(_) => unreadable(state, uri.path(), headers),
    }
}

/// The 500 answer when the setting could not be read.
fn unreadable(state: &AppState, path: &str, headers: &HeaderMap) -> Response {
    if is_hf_path(path) {
        return HfError::internal().into_response();
    }
    respond_problem(state, path, headers, ProblemKind::Internal, INTERNAL_DETAIL)
}
