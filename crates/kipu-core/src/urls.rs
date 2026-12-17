// SPDX-License-Identifier: Apache-2.0
//! Addresses of the browser pages and the download path of a model.
//!
//! Every model lives under `/models/`, so no model address can ever collide with a top-level
//! page, and a new kind of resource (datasets, say) can take its own prefix without reserving a
//! word from the namespaces. Namespaces and names are already restricted to URL-safe
//! characters, so the segments are used as they are.

/// First segment of every model address.
pub const MODELS_PREFIX: &str = "models";

/// Number of leading segments of `/models/{ns}/{name}/resolve/{revision}/`, the root that
/// relative links in a model card may never climb above.
pub const REVISION_ROOT_SEGMENTS: usize = 5;

/// `/models`, the listing of every model.
#[must_use]
pub fn models_index() -> String {
    format!("/{MODELS_PREFIX}")
}

/// `/models/{namespace}`, the models of one namespace.
#[must_use]
pub fn namespace_path(namespace: &str) -> String {
    format!("/{MODELS_PREFIX}/{namespace}")
}

/// `/models/{namespace}/{name}`, the page of one model.
#[must_use]
pub fn model_path(namespace: &str, name: &str) -> String {
    format!("/{MODELS_PREFIX}/{namespace}/{name}")
}

/// `/models/{namespace}/{name}/resolve/{revision}/{path}`, one file at one revision. `revision`
/// and `path` must already be percent-encoded.
#[must_use]
pub fn resolve_path(namespace: &str, name: &str, revision: &str, path: &str) -> String {
    format!("{}/resolve/{revision}/{path}", model_path(namespace, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_address_sits_under_models() {
        assert_eq!(models_index(), "/models");
        assert_eq!(namespace_path("ada"), "/models/ada");
        assert_eq!(model_path("ada", "bert"), "/models/ada/bert");
    }

    #[test]
    fn resolve_path_appends_revision_and_file() {
        assert_eq!(
            resolve_path("ada", "bert", "main", "config.json"),
            "/models/ada/bert/resolve/main/config.json"
        );
    }

    #[test]
    fn the_revision_root_has_five_segments() {
        let root = resolve_path("a", "b", "main", "");
        let segments = root.split('/').filter(|s| !s.is_empty()).count();
        assert_eq!(segments, REVISION_ROOT_SEGMENTS);
    }
}
