// SPDX-License-Identifier: Apache-2.0
//! The access tab of a model in the browser: people and teams with a role on it.

use axum::Router;

use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
}
