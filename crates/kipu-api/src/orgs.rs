// SPDX-License-Identifier: Apache-2.0
//! Organizations and members over JSON, and the rules both the API and the pages use.

use axum::Router;

use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
}
