// SPDX-License-Identifier: Apache-2.0
//! The protocol version check. A client names the protocol major version
//! it speaks in the `Kipu-Protocol` request header. A request without the header, such as one
//! from a browser or curl, is served; one that names another version is refused, so a client that
//! has drifted away from this server fails loudly instead of misbehaving.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use kipu_core::wire::{PROTOCOL_HEADER, PROTOCOL_VERSION};

use crate::problem::ProblemKind;
use crate::repo_auth::api_problem;
use crate::state::AppState;

/// Refuse a request that names a protocol version other than this server's.
pub(crate) async fn check_protocol(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let named = request.headers().get(PROTOCOL_HEADER).map(|value| {
        value
            .to_str()
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
    });
    match named {
        Some(version) if version != Some(PROTOCOL_VERSION) => api_problem(
            &state,
            ProblemKind::UnsupportedProtocol,
            format!("This server speaks protocol version {PROTOCOL_VERSION}."),
        ),
        _ => next.run(request).await,
    }
}
