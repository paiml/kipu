// SPDX-License-Identifier: Apache-2.0
//! The JSON request body extractor for `/api/v1`, which answers a bad body with a problem
//! document instead of axum's plain-text rejection.

use axum::body::to_bytes;
use axum::extract::{FromRequest, Request};
use axum::response::Response;
use serde::de::DeserializeOwned;

use crate::problem::ProblemKind;
use crate::repo_auth::api_problem;
use crate::state::AppState;

/// Largest JSON body accepted, in bytes (64 MiB): a manifest of a very large repository.
pub(crate) const MAX_JSON_BYTES: usize = 64 * 1024 * 1024;

/// A request body parsed as `T`.
#[derive(Debug)]
pub(crate) struct ApiJson<T>(pub(crate) T);

impl<T: DeserializeOwned> FromRequest<AppState> for ApiJson<T> {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let bytes = to_bytes(request.into_body(), MAX_JSON_BYTES)
            .await
            .map_err(|_| {
                api_problem(
                    state,
                    ProblemKind::TooLarge,
                    "The request body is too large or could not be read.",
                )
            })?;
        serde_json::from_slice(&bytes).map(Self).map_err(|err| {
            api_problem(
                state,
                ProblemKind::InvalidRequest,
                format!("The request body is not valid: {err}"),
            )
        })
    }
}
