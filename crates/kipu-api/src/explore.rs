// SPDX-License-Identifier: Apache-2.0
//! The pages that list models: the landing page at `/`, the Models view at `/models` and the
//! page of one namespace.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use axum::Extension;
use kipu_meta::{FoundModel, MetaError};
use kipu_web::catalog::{self as render, CatalogView};
use kipu_web::components::ModelRow;
use kipu_web::layout::Viewer;
use kipu_web::orgs::OrgProfileView;
use kipu_web::pages;

use crate::auth::Auth;
use crate::catalog::{self, Counted, Filters, Found, Listing, Shown, ViewQuery};
use crate::csrf;
use crate::http::{html_response, html_with_optional_cookie, see_other_with_cookies};
use crate::settings::internal_failure;
use crate::state::AppState;

/// Models shown on the landing page.
const LANDING_LIMIT: u32 = 24;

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
        let search = Filters {
            q: filters.q,
            ..Filters::default()
        };
        return see_other_with_cookies(&Listing::with_filters(search).href(), &[]);
    }
    let found = match catalog::newest(&state, &auth, LANDING_LIMIT).await {
        Ok(found) => found,
        Err(err) => return listing_failed(&state, &uri, &headers, &err),
    };
    let shown = catalog::shown_of(&state, &auth, found).await;
    let rows = rows_of(&shown);
    render_for(&auth, &headers, |viewer| {
        render::landing_page(viewer, &rows).into_string()
    })
}

/// `GET /models`: the models the caller may see, filtered by `?q=` and the sidebar parameters,
/// in the order `sort` names, a page of 30 at a time.
pub(crate) async fn models_index(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(query): Query<ViewQuery>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let listing = Listing::from_query(query);
    let view = match models_view(&state, &auth, &listing).await {
        Ok(view) => view,
        Err(err) => return listing_failed(&state, &uri, &headers, &err),
    };
    let rows = rows_of(&view.shown);
    let (prev, next) = catalog::pager_links(&listing, view.page, view.pages);
    let page = CatalogView {
        query: listing.filters.query(),
        filters: listing.filters.active(),
        facets: catalog::facet_groups(&view.counted, &listing),
        models: rows,
        total: view.total,
        page: view.page,
        pages: view.pages,
        prev,
        next,
        sort: listing.sort.keyword(),
    };
    render_for(&auth, &headers, |viewer| {
        render::models_page(viewer, &page).into_string()
    })
}

/// What the Models view shows, read from the store and ready to render.
struct ModelsView {
    total: u64,
    page: u32,
    pages: u32,
    counted: Vec<Counted>,
    shown: Vec<Shown>,
}

/// The page, its sidebar counts and the rows of `listing`, from the store.
async fn models_view(
    state: &AppState,
    auth: &Auth,
    listing: &Listing,
) -> Result<ModelsView, MetaError> {
    let Found {
        models,
        total,
        page,
        pages,
    } = catalog::find_page(state, auth, listing).await?;
    let counted = catalog::counts_for(state, auth, listing).await?;
    let shown = catalog::shown_of(state, auth, models).await;
    Ok(ModelsView {
        total,
        page,
        pages,
        counted,
        shown,
    })
}

/// The answer when the store could not list the models: the generic error page, with the cause
/// in the log only.
fn listing_failed(state: &AppState, uri: &Uri, headers: &HeaderMap, err: &MetaError) -> Response {
    tracing::error!(error = %err, path = uri.path(), "listing models failed");
    internal_failure(state, uri, headers)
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

/// The rows of the list, borrowing the models.
fn rows_of(shown: &[Shown]) -> Vec<ModelRow<'_>> {
    shown
        .iter()
        .map(|model| ModelRow {
            name: &model.name,
            href: &model.href,
            visibility: model.visibility,
            summary: &model.summary,
            topic: model.topic.as_deref(),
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
    found: Vec<FoundModel>,
    profile: Option<&OrgProfileView<'_>>,
) -> Response {
    let shown = catalog::shown_of(state, auth, found).await;
    let rows = rows_of(&shown);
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
