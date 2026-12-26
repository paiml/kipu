// SPDX-License-Identifier: Apache-2.0
//! The access settings of the instance through the real router: what a visitor can reach when
//! anonymous browsing is on and off, what signing in still needs, what an older database means,
//! the form that changes the settings, and the visibility of new models.

use axum::http::{header, Method, StatusCode};
use serde_json::{json, Value};

use crate::auth_tests::{add_grace, get_with, sign_in};
use crate::compat_test_client::{get as hf_get, hf};
use crate::lifecycle_tests::{audit_count, fetch, is_problem, push, req, users, Users};
use crate::settings_tests::{get_page, post, session_for, Browser};
use crate::tests::{cookie_of, fixture, send, text_of, Fixture, HTML, PASSWORD};

/// Addresses that show something of the public model `ada/m`, or that list models.
const PAGES: [&str; 8] = [
    "/",
    "/models",
    "/models?q=m",
    "/models/ada",
    "/models/ada/m",
    "/models/ada/m/files",
    "/models/ada/m/commits",
    "/_design",
];
const API: [&str; 7] = [
    "/api/v1/models",
    "/api/v1/models?q=m",
    "/api/v1/models/ada/m",
    "/api/v1/models/ada/m/refs",
    "/api/v1/models/ada/m/tree/main",
    "/api/v1/models/ada/m/commits",
    "/models/ada/m/resolve/main/weights.bin",
];
const HF: [&str; 4] = [
    "/hf/api/models",
    "/hf/api/models/ada/m",
    "/hf/api/models/ada/m/tree/main",
    "/hf/ada/m/resolve/main/weights.bin",
];

/// A server with the public model `ada/m`.
async fn public_model() -> Users {
    let u = users().await;
    push(&u, "m", "public", &[("weights.bin", b"0123456789")]).await;
    u
}

async fn set(fx: &Fixture, key: &str, value: &str) {
    fx.state.meta.set_setting(key, value).await.unwrap();
}

/// A server with the public model `ada/m` on which everybody has to sign in.
async fn closed() -> Users {
    let u = public_model().await;
    set(&u.fx, "anonymous_browsing", "off").await;
    u
}

/// `handle`'s browser, with a CSRF value.
async fn browser_of(fx: &Fixture, handle: &str) -> Browser {
    let cookie = session_for(fx, handle, PASSWORD).await;
    let page = send(
        &fx.app,
        get_with("/settings/profile", Some(&cookie), Some(HTML)),
    )
    .await;
    Browser {
        csrf: cookie_of(&page).unwrap(),
        cookie,
    }
}

#[tokio::test]
async fn visitors_browse_public_models_by_default() {
    let u = public_model().await;
    for path in PAGES {
        let response = send(&u.fx.app, get_with(path, None, Some(HTML))).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    for path in API {
        assert_eq!(
            fetch(&u.fx, path, None, &[]).await.0,
            StatusCode::OK,
            "{path}"
        );
    }
    for path in HF {
        assert_eq!(
            hf_get(&u.fx, path, None).await.status,
            StatusCode::OK,
            "{path}"
        );
    }
}

#[tokio::test]
async fn the_value_that_older_versions_stored_does_not_close_the_instance() {
    let u = public_model().await;
    let meta = &u.fx.state.meta;
    set(&u.fx, "anonymous_access", "false").await;
    let (status, _) = req(&u.fx, "GET", "/api/v1/models/ada/m", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(meta
        .get_setting("anonymous_access")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn a_closed_instance_sends_browsers_to_sign_in_and_back() {
    let u = closed().await;
    for path in PAGES {
        let response = send(&u.fx.app, get_with(path, None, Some(HTML))).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        assert!(location.starts_with("/login?next=%2F"), "{location}");
    }
}

#[tokio::test]
async fn a_closed_instance_answers_programs_with_401_and_names_no_model() {
    let u = closed().await;
    for path in API
        .into_iter()
        .chain(["/api/v1/models/ada/missing", "/nowhere"])
    {
        let (status, headers, text) = fetch(&u.fx, path, None, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer", "{path}");
        let body: Value = serde_json::from_str(&text).unwrap();
        assert!(is_problem(&body, "unauthenticated"), "{path}");
    }
    for path in HF {
        let reply = hf_get(&u.fx, path, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.error().0, "Unauthenticated", "{path}");
    }
    let head = hf(&u.fx, Method::HEAD, HF[3], None, &[], "").await;
    assert_eq!(head.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_closed_instance_serves_signed_in_people_and_tokens() {
    let u = closed().await;
    let cookie = session_for(&u.fx, "ada", PASSWORD).await;
    // The home page sends signed-in people on to their models, so it is left out.
    for path in &PAGES[1..] {
        let response = send(&u.fx.app, get_with(path, Some(&cookie), Some(HTML))).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    for path in API {
        let (status, ..) = fetch(&u.fx, path, Some(&u.ada), &[]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    let reply = hf_get(&u.fx, HF[3], Some(&u.ada)).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn signing_in_the_health_check_and_static_files_stay_open() {
    let u = closed().await;
    for path in ["/login", "/healthz", "/static/style.css"] {
        let response = send(&u.fx.app, get_with(path, None, Some(HTML))).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    let response = sign_in(&u.fx, "ada", PASSWORD, None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    for path in ["/login/", "/loginx", "/healthz/x", "/static"] {
        let (status, ..) = fetch(&u.fx, path, None, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn an_unknown_stored_value_closes_the_instance() {
    let u = public_model().await;
    set(&u.fx, "anonymous_browsing", "maybe").await;
    let (status, _) = req(&u.fx, "GET", "/api/v1/models", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_administrator_closes_and_opens_the_instance_from_the_overview() {
    let u = public_model().await;
    let browser = browser_of(&u.fx, "ada").await;
    let off = [("default_visibility", "internal")];
    let saved = post(&u.fx, &browser, "/admin/settings", &off).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(saved.headers()[header::LOCATION], "/admin?saved=1");
    let (status, _) = req(&u.fx, "GET", "/api/v1/models/ada/m", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let page = text_of(get_page(&u.fx, &browser, "/admin?saved=1").await).await;
    assert!(page.contains("Access settings saved."));
    assert!(page.contains("<option value=\"internal\" selected>"));

    post(&u.fx, &browser, "/admin/settings", &off).await;
    assert_eq!(audit_count(&u.fx, "instance.access").await, 1);
    let on = [
        ("default_visibility", "internal"),
        ("anonymous_access", "on"),
    ];
    post(&u.fx, &browser, "/admin/settings", &on).await;
    let (status, _) = req(&u.fx, "GET", "/api/v1/models/ada/m", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audit_count(&u.fx, "instance.access").await, 2);
}

#[tokio::test]
async fn the_settings_form_refuses_others_and_bad_values_and_changes_nothing() {
    let fx = fixture().await;
    crate::tests::complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    let member = browser_of(&fx, "grace").await;
    let fields = [("default_visibility", "public")];
    let refused = post(&fx, &member, "/admin/settings", &fields).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    let admin = browser_of(&fx, "ada").await;
    let forged = Browser {
        csrf: "forged".to_owned(),
        cookie: format!("{}; kipu_csrf={}", admin.cookie, admin.csrf),
    };
    let request = crate::settings_tests::request(
        "POST",
        "/admin/settings",
        Some(&forged.cookie),
        Some(HTML),
        &[("default_visibility", "public"), ("csrf", &forged.csrf)],
    );
    assert_eq!(send(&fx.app, request).await.status(), StatusCode::FORBIDDEN);
    for bad in [&[][..], &[("default_visibility", "gated")][..]] {
        let refused = post(&fx, &admin, "/admin/settings", bad).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    }
    let meta = &fx.state.meta;
    let browsing = meta.get_setting("anonymous_browsing").await.unwrap();
    assert_eq!(browsing.as_deref(), Some("on"));
    let level = meta.get_setting("default_visibility").await.unwrap();
    assert_eq!(level.as_deref(), Some("private"));
}

/// Create a model without naming a visibility, and return the one it got.
async fn created_visibility(u: &Users, name: &str) -> Value {
    let body = json!({"namespace": "ada", "name": name});
    let (status, model) = req(&u.fx, "POST", "/api/v1/models", Some(&u.ada), Some(&body)).await;
    assert_eq!(status, StatusCode::CREATED);
    model["visibility"].clone()
}

#[tokio::test]
async fn a_new_model_takes_the_default_visibility_unless_one_is_named() {
    let u = users().await;
    assert_eq!(created_visibility(&u, "first").await, "private");
    set(&u.fx, "default_visibility", "internal").await;
    assert_eq!(created_visibility(&u, "second").await, "internal");
    let body = json!({"namespace": "ada", "name": "third", "visibility": "public"});
    let (_, named) = req(&u.fx, "POST", "/api/v1/models", Some(&u.ada), Some(&body)).await;
    assert_eq!(named["visibility"], "public");
    let browser = browser_of(&u.fx, "ada").await;
    let form = text_of(get_page(&u.fx, &browser, "/models/new").await).await;
    assert!(form.contains("<option value=\"internal\" selected>"));
}

#[tokio::test]
async fn a_stored_default_that_cannot_be_used_means_private() {
    let u = users().await;
    for (name, stored) in [("a1", "gated"), ("a2", "nonsense"), ("a3", "")] {
        set(&u.fx, "default_visibility", stored).await;
        assert_eq!(created_visibility(&u, name).await, "private", "{stored}");
    }
}
