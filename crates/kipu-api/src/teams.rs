// SPDX-License-Identifier: Apache-2.0
//! Teams of an organization over JSON.

use axum::Router;

use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
}
