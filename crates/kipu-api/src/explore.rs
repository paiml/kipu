// SPDX-License-Identifier: Apache-2.0
//! The pages that list models: the landing page at `/`, the Models view at `/models` and the
//! page of one namespace.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use axum::Extension;
use kipu_core::urls;
use kipu_meta::Repo;
use kipu_web::catalog::{self, CatalogView};
use kipu_web::components::ModelRow;
use kipu_web::layout::Viewer;
use kipu_web::orgs::OrgProfileView;
use kipu_web::pages;

use crate::auth::Auth;
use crate::catalog::{
    counts_of, entries_of, facet_groups, load_entries, read_meta, Entry, Filters,
};
use crate::csrf;
use crate::http::{html_response, html_with_optional_cookie, see_other_with_cookies};
use crate::settings::internal_failure;
use crate::state::AppState;

/// Models shown on the landing page.
const LANDING_LIMIT: usize = 24;

/// `GET /`: the landing page for a visitor, with the latest models. A signed-in person is sent
/// to the Models view, and an old search link (`/?q=`) goes to the same search there.
pub(crate) async fn home(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(filters): Query<Filters>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let filters = filters.cleaned();
    if auth.0.is_some() || !filters.query().is_empty() {
        return see_other_with_cookies(
            &Filters {
                q: filters.q,
                ..Filters::default()
            }
            .href(),
            &[],
        );
    }
    let Some(mut entries) = load_entries(&state, &auth, "").await else {
        return internal_failure(&state, &uri, &headers);
    };
    entries.truncate(LANDING_LIMIT);
    read_meta(&state, &mut entries).await;
    let texts = texts_of(&entries);
    let rows = rows_of(&entries, &texts);
    render_for(&auth, &headers, |viewer| {
        catalog::landing_page(viewer, &rows).into_string()
    })
}

/// `GET /models`: every model the caller may see, newest first, filtered by `?q=` and the
/// sidebar parameters.
pub(crate) async fn models_index(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(filters): Query<Filters>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let filters = filters.cleaned();
    let Some(mut entries) = load_entries(&state, &auth, filters.query()).await else {
        return internal_failure(&state, &uri, &headers);
    };
    read_meta(&state, &mut entries).await;
    let counted = counts_of(&entries, &filters);
    entries.retain(|entry| filters.matches(entry));
    let texts = texts_of(&entries);
    let view = CatalogView {
        query: filters.query(),
        filters: filters.active(),
        facets: facet_groups(&counted, &filters),
        models: rows_of(&entries, &texts),
    };
    render_for(&auth, &headers, |viewer| {
        catalog::models_page(viewer, &view).into_string()
    })
}

/// Renders a page for an anonymous or a signed-in caller, setting the CSRF cookie when needed.
fn render_for(
    auth: &Auth,
    headers: &HeaderMap,
    page: impl FnOnce(Option<&Viewer<'_>>) -> String,
) -> Response {
    match &auth.0 {
        None => html_response(StatusCode::OK, page(None)),
        Some(principal) => {
            let (csrf, set_cookie) = csrf::csrf_for_page(headers);
            let html = page(Some(&principal.viewer(&csrf)));
            // The list names models only this person may see: no shared cache keeps it.
            let mut response = html_with_optional_cookie(StatusCode::OK, html, set_cookie);
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            response
        }
    }
}

/// What a card shows of an entry besides its visibility: its name, page address and topic.
struct Text {
    name: String,
    href: String,
    topic: Option<String>,
}

fn texts_of(entries: &[Entry]) -> Vec<Text> {
    entries
        .iter()
        .map(|entry| Text {
            name: format!("{}/{}", entry.repo.namespace, entry.repo.name),
            href: urls::model_path(&entry.repo.namespace, &entry.repo.name),
            topic: entry.categories().into_iter().next(),
        })
        .collect()
}

fn rows_of<'a>(entries: &'a [Entry], texts: &'a [Text]) -> Vec<ModelRow<'a>> {
    entries
        .iter()
        .zip(texts)
        .map(|(entry, text)| ModelRow {
            name: &text.name,
            href: &text.href,
            visibility: entry.repo.visibility,
            summary: &entry.summary,
            topic: text.topic.as_deref(),
        })
        .collect()
}

/// The page of one namespace: its profile when it is an organization, then its models, or a note
/// when it has none the caller can see. A signed-in view names what only this person may see, so
/// no shared cache keeps it.
pub(crate) async fn namespace_response(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    namespace: &str,
    repos: &[Repo],
    profile: Option<&OrgProfileView<'_>>,
) -> Response {
    let mut entries = entries_of(state, repos.to_vec()).await;
    read_meta(state, &mut entries).await;
    let texts = texts_of(&entries);
    let rows = rows_of(&entries, &texts);
    let (csrf, set_cookie) = match auth.0 {
        Some(_) => csrf::csrf_for_page(headers),
        None => (String::new(), None),
    };
    let viewer = auth.0.as_ref().map(|principal| principal.viewer(&csrf));
    let html = pages::namespace_page(viewer.as_ref(), namespace, &rows, profile).into_string();
    let mut response = html_with_optional_cookie(StatusCode::OK, html, set_cookie);
    if auth.0.is_some() {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
    }
    response
}
