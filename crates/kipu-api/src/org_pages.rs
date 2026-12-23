// SPDX-License-Identifier: Apache-2.0
//! Organization pages in the browser: list, creation, profile settings, members, invitations.

use axum::Router;

use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
}
