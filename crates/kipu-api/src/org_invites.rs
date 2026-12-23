// SPDX-License-Identifier: Apache-2.0
//! Invitations to an organization over JSON: sending, withdrawing, accepting, declining.

use axum::Router;

use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
}
