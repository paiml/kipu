// SPDX-License-Identifier: Apache-2.0
//! Attacks on the Hugging Face compatibility layer through the real router. Hidden and missing
//! models are compared answer by answer on every route, odd paths and methods are sent to the
//! layer, and revisions, purged files, paging, headers and cross-site requests are pushed on
//! purpose.

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use kipu_core::Digest;
use kipu_meta::RepoState;
use serde_json::{json, Value};

use crate::access_tests::{account, token_with};
use crate::auth_tests::{make_token, session_value_of, sign_in};
use crate::compat_test_client::commit_of;
use crate::lifecycle_tests::{commit_files, push, users, Users};
use crate::tests::{send, Fixture, PASSWORD};
use crate::transfer_tests::{api, call, commit, commit_body, create, manifest, upload, FAR_FUTURE};

const FILE: &[u8] = b"weights of the model, a few bytes long";
const NOTES: &[u8] = b"a readme that anyone may read";
const BIN: &[u8] = &[0, 159, 146, 150, 255, 1, 2, 3];
const DELETED_AT: &str = "2026-01-01T00:00:00Z";
const WRONG_NAME: &str = "nothing";
const FORTY_DIGITS: &str = "1111111111111111111111111111111111111111";

/// The answer of one request, as a client sees it. The request id is left out, since it differs
/// for every answer.
#[derive(Debug, PartialEq)]
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Whether the answer is a JSON error with the sentence in `error`, as the layer writes them.
    fn is_json_error(&self) -> bool {
        self.header("x-error-code").is_some()
            && serde_json::from_slice::<Value>(&self.body)
                .is_ok_and(|value| value["error"].is_string())
    }
}

/// Who sends a request: nobody, a bearer token, or a session cookie.
#[derive(Debug, Clone, Copy)]
enum Who<'a> {
    Anon,
    Token(&'a str),
    Cookie(&'a str),
}

/// One request to the layer with extra headers and an optional JSON body.
async fn ask_with(
    fx: &Fixture,
    method: Method,
    path: &str,
    who: Who<'_>,
    extra: &[(&str, &str)],
    body: Option<&str>,
) -> Answer {
    let mut builder = Request::builder().method(method).uri(path);
    builder = match who {
        Who::Anon => builder,
        Who::Token(token) => builder.header(header::AUTHORIZATION, format!("Bearer {token}")),
        Who::Cookie(value) => builder.header(header::COOKIE, format!("kipu_session={value}")),
    };
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let payload = match body {
        Some(text) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(text.to_owned())
        }
        None => Body::empty(),
    };
    let response = send(&fx.app, builder.body(payload).unwrap()).await;
    let status = response.status();
    let mut headers = response.headers().clone();
    headers.remove("x-request-id");
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Answer {
        status,
        headers,
        body: body.to_vec(),
    }
}

/// One request with no extra headers and no body.
async fn ask(fx: &Fixture, method: Method, path: &str, who: Who<'_>) -> Answer {
    ask_with(fx, method, path, who, &[], None).await
}

/// A GET with a caller's token, as the owner of the models.
async fn owner_get(u: &Users, path: &str) -> Answer {
    ask(&u.fx, Method::GET, path, Who::Token(&u.ada)).await
}

/// `ada/priv` (private), `ada/int` (internal), `ada/view` (View-only with a binary file),
/// `ada/soft` (soft-deleted) and `ada/taken` (taken down by an operator). Every one holds `f`.
async fn world() -> Users {
    let u = users().await;
    push(&u, "priv", "private", &[("f", FILE)]).await;
    push(&u, "int", "internal", &[("f", FILE)]).await;
    push(&u, "view", "view_only", &[("f", FILE), ("w.bin", BIN)]).await;
    push(&u, "soft", "public", &[("f", FILE)]).await;
    push(&u, "taken", "public", &[("f", FILE)]).await;
    for (name, to, stamp) in [
        ("soft", RepoState::SoftDeleted, Some(DELETED_AT)),
        ("taken", RepoState::TakenDown, None),
    ] {
        let id =
            u.fx.state
                .meta
                .get_repo("ada", name)
                .await
                .unwrap()
                .unwrap()
                .id;
        let moved =
            u.fx.state
                .meta
                .transition_repo(id, RepoState::Active, to, stamp)
                .await
                .unwrap();
        assert!(moved, "{name}");
    }
    u
}

/// Every route of the layer, with `{n}` for the model name: method, path and body.
const ROUTES: &[(&str, &str, Option<&str>)] = &[
    ("GET", "/hf/api/models/ada/{n}", None),
    ("GET", "/hf/api/models/ada/{n}?blobs=true", None),
    ("GET", "/hf/api/models/ada/{n}/revision/main", None),
    (
        "GET",
        "/hf/api/models/ada/{n}/revision/0123456789abcdef0123456789abcdef01234567",
        None,
    ),
    ("GET", "/hf/api/models/ada/{n}/refs", None),
    ("GET", "/hf/api/models/ada/{n}/commits/main", None),
    (
        "GET",
        "/hf/api/models/ada/{n}/commits/main?p=1&limit=1",
        None,
    ),
    ("GET", "/hf/api/models/ada/{n}/tree/main", None),
    (
        "GET",
        "/hf/api/models/ada/{n}/tree/main/f?expand=true",
        None,
    ),
    ("GET", "/hf/ada/{n}/resolve/main/f", None),
    ("HEAD", "/hf/ada/{n}/resolve/main/f", None),
    (
        "POST",
        "/hf/api/models/ada/{n}/paths-info/main",
        Some(r#"{"paths":["f"]}"#),
    ),
];

#[tokio::test]
async fn hidden_models_answer_like_missing_ones_on_every_route() {
    let u = world().await;
    let (carol_id, carol) = account(&u.fx, "carol").await;
    let limited = token_with(&u.fx, u.ada_id, &["models:read"], &["acme"]).await;
    let noread = make_token(&u.fx, &carol_id.to_string(), &["orgs:admin"], FAR_FUTURE).await;
    let strangers = [
        ("anon", Who::Anon),
        ("carol", Who::Token(&carol)),
        ("limited", Who::Token(&limited)),
        ("noread", Who::Token(&noread)),
    ];
    // Of a model that the caller may see, a token without the scope is told what it lacks.
    let own = make_token(&u.fx, &u.ada_id.to_string(), &["orgs:admin"], FAR_FUTURE).await;
    let told = ask(
        &u.fx,
        Method::GET,
        "/hf/api/models/ada/priv",
        Who::Token(&own),
    )
    .await;
    assert_eq!(told.status, StatusCode::FORBIDDEN);
    let owner = ("owner", Who::Token(&u.ada));
    let cases: Vec<(&str, Vec<(&str, Who<'_>)>)> = vec![
        ("priv", strangers.to_vec()),
        ("int", vec![("anon", Who::Anon)]),
        ("soft", [strangers.to_vec(), vec![owner]].concat()),
        ("taken", [strangers.to_vec(), vec![owner]].concat()),
    ];
    let mut mismatches = Vec::new();
    for (name, callers) in &cases {
        for (method, template, body) in ROUTES {
            let path = template.replace("{n}", name);
            let missing = template.replace("{n}", WRONG_NAME);
            for (label, who) in callers {
                let method = Method::from_bytes(method.as_bytes()).unwrap();
                let a = ask_with(&u.fx, method.clone(), &path, *who, &[], *body).await;
                let b = ask_with(&u.fx, method.clone(), &missing, *who, &[], *body).await;
                if a != b {
                    mismatches.push(format!(
                        "{name} {label} {method} {template}: {} vs {}",
                        a.status, b.status
                    ));
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn the_list_and_its_links_do_not_show_hidden_models() {
    let u = world().await;
    let (_, carol) = account(&u.fx, "carol").await;
    let anon = ask(&u.fx, Method::GET, "/hf/api/models?limit=100", Who::Anon).await;
    let stranger = ask(
        &u.fx,
        Method::GET,
        "/hf/api/models?limit=100",
        Who::Token(&carol),
    )
    .await;
    for (who, answer, hidden) in [
        ("anon", &anon, ["priv", "int", "soft", "taken"]),
        ("carol", &stranger, ["priv", "soft", "taken", "xx"]),
    ] {
        let text = String::from_utf8_lossy(&answer.body);
        for name in hidden {
            assert!(!text.contains(&format!("ada/{name}")), "{who} sees {name}");
        }
    }
    for name in ["priv", "soft", "taken"] {
        let by_name = format!("/hf/api/models?search={name}");
        let found = ask(&u.fx, Method::GET, &by_name, Who::Token(&carol)).await;
        let nothing = ask(
            &u.fx,
            Method::GET,
            "/hf/api/models?search=zzqq",
            Who::Token(&carol),
        )
        .await;
        assert_eq!(found.body, nothing.body, "{name}");
    }
}

#[tokio::test]
async fn view_only_binary_files_are_gated_for_strangers() {
    let u = world().await;
    let (_, carol) = account(&u.fx, "carol").await;
    let path = "/hf/ada/view/resolve/main/w.bin";
    for who in [Who::Anon, Who::Token(&carol)] {
        let get = ask(&u.fx, Method::GET, path, who).await;
        let head = ask(&u.fx, Method::HEAD, path, who).await;
        assert_eq!(get.status, StatusCode::FORBIDDEN, "{who:?}");
        assert_eq!(head.status, StatusCode::FORBIDDEN, "{who:?}");
        assert!(!get.body.windows(BIN.len()).any(|w| w == BIN), "{who:?}");
        for name in ["etag", "x-linked-etag", "x-linked-size"] {
            assert!(head.header(name).is_none(), "{name} {who:?}");
        }
    }
    let sha = Digest::sha256_of(BIN).hex();
    for listing in [
        "/hf/api/models/ada/view?blobs=true",
        "/hf/api/models/ada/view/tree/main?recursive=true",
    ] {
        for (who, shown) in [(Who::Anon, false), (Who::Token(&u.ada), true)] {
            let answer = ask(&u.fx, Method::GET, listing, who).await;
            assert_eq!(answer.status, StatusCode::OK);
            let text = String::from_utf8_lossy(&answer.body);
            assert_eq!(text.contains(&sha), shown, "{listing} {who:?}");
        }
    }
}

/// The answers for a purged file at an old revision: every form of the read is refused.
async fn assert_purged_refusals(u: &Users, first: Digest) {
    let old = format!("/hf/ada/m/resolve/{}/f", commit_of(&first));
    let get = owner_get(u, &old).await;
    assert_eq!(get.status, StatusCode::NOT_FOUND);
    assert_eq!(
        get.header("x-error-message"),
        Some("The bytes were removed.")
    );
    let etag = format!("\"{}\"", Digest::sha256_of(FILE).hex());
    let range = ask_with(
        &u.fx,
        Method::GET,
        &old,
        Who::Token(&u.ada),
        &[("range", "bytes=0-4")],
        None,
    )
    .await;
    let cond = ask_with(
        &u.fx,
        Method::GET,
        &old,
        Who::Token(&u.ada),
        &[("if-none-match", &etag)],
        None,
    )
    .await;
    assert_eq!(range.status, StatusCode::NOT_FOUND);
    assert_eq!(cond.status, StatusCode::NOT_FOUND);
    let head = ask(&u.fx, Method::HEAD, &old, Who::Token(&u.ada)).await;
    assert_eq!(head.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn purged_bytes_stay_gone_on_every_revision_and_in_listings() {
    let u = users().await;
    let first = push(&u, "m", "public", &[("f", FILE)]).await;
    let second = commit_files(&u, "m", &[("f", FILE), ("g", NOTES)], Some(first)).await;
    let body = json!({"path": "f", "reason": "court order", "confirm": true});
    let (status, _) = call(
        &u.fx,
        api(
            "POST",
            "/api/v1/models/ada/m/purge",
            Some(&u.ada),
            Some(&body),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_purged_refusals(&u, first).await;
    let listings = [
        format!(
            "/hf/api/models/ada/m/tree/{}?recursive=true",
            commit_of(&first)
        ),
        format!(
            "/hf/api/models/ada/m/revision/{}?blobs=true",
            commit_of(&second)
        ),
        "/hf/api/models/ada/m?blobs=true".to_owned(),
    ];
    let mut shown = Vec::new();
    for path in listings {
        let answer = owner_get(&u, &path).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        let text = String::from_utf8_lossy(&answer.body);
        assert!(text.contains("\"f\""), "the name stays listed: {path}");
        if text.contains(&Digest::sha256_of(FILE).hex()) {
            shown.push(path);
        }
    }
    assert!(
        shown.is_empty(),
        "the SHA-256 of purged bytes is shown by {shown:?}"
    );
}

#[tokio::test]
async fn another_models_revision_is_missing_in_every_form_and_route() {
    let u = users().await;
    let a = push(&u, "a", "public", &[("f", FILE)]).await;
    let b = push(&u, "b", "public", &[("f", NOTES)]).await;
    let routes = [
        ("/hf/ada/{n}/resolve/{r}/f", "GET"),
        ("/hf/api/models/ada/{n}/revision/{r}", "GET"),
        ("/hf/api/models/ada/{n}/commits/{r}", "GET"),
        ("/hf/api/models/ada/{n}/tree/{r}", "GET"),
    ];
    for (own, _other, other_rev) in [("a", "b", &b), ("b", "a", &a)] {
        let forms = [
            commit_of(other_rev),
            other_rev.hex(),
            format!("blake3:{}", other_rev.hex()),
            commit_of(other_rev).to_uppercase(),
            commit_of(other_rev)[..39].to_owned(),
        ];
        for form in forms {
            for (template, _) in routes {
                let path = template.replace("{n}", own).replace("{r}", &form);
                let reply = owner_get(&u, &path).await;
                assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
                assert_eq!(
                    reply.header("x-error-code"),
                    Some("RevisionNotFound"),
                    "{path}"
                );
            }
        }
        let own_id = if own == "a" { &a } else { &b };
        let control = owner_get(
            &u,
            &format!("/hf/ada/{own}/resolve/{}/f", commit_of(own_id)),
        )
        .await;
        assert_eq!(control.status, StatusCode::OK, "{own}");
    }
}

#[tokio::test]
async fn odd_paths_never_reach_other_routes_or_hidden_data() {
    let u = world().await;
    let (_, carol) = account(&u.fx, "carol").await;
    let paths = [
        "/hf//api/models/ada/priv",
        "/hf/api/v1/models/ada/priv",
        "/hf/../api/v1/models/ada/priv",
        "/hf/%2e%2e/api/v1/models/ada/priv",
        "/hf/api/models/ada%2Fpriv",
        "/hf/ada/priv/resolve/main/..%2F..%2Fpriv%2Ff",
        "/hf/ada/priv/resolve/main/../../priv/f",
        "/hf/api/models/ada/priv/tree/main/%2e%2e/f",
        "/hf/api/models/ada/priv/tree/main/",
        "/hf/api/models/ada/priv/",
        "/hf/api/models/ada/priv/commits/main/",
        "/hf/ada/priv/resolve/main/f/",
        "/hf/ada//priv/resolve/main/f",
        "/hf/api/models/%61da/priv",
        "/hf/ada/priv/resolve/main/%66",
    ];
    let mut leaks = Vec::new();
    for path in paths {
        for who in [Who::Anon, Who::Token(&carol)] {
            let answer = ask(&u.fx, Method::GET, path, who).await;
            if answer.status.is_success() || !answer.is_json_error() {
                leaks.push(format!("{path} {who:?}: {}", answer.status));
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

#[tokio::test]
async fn writes_are_refused_and_change_nothing() {
    let u = world().await;
    let paths = [
        "/hf/api/models/ada/newone",
        "/hf/api/models/ada/priv/tree/main",
        "/hf/ada/priv/resolve/main/f",
        "/hf/api/models/ada/priv/revision/main",
        "/hf/api/models/ada/priv/refs",
        "/hf/api/models",
    ];
    let body = r#"{"namespace":"ada","name":"newone","visibility":"public"}"#;
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        for path in paths {
            for who in [Who::Anon, Who::Token(&u.ada)] {
                let answer = ask_with(&u.fx, method.clone(), path, who, &[], Some(body)).await;
                assert_eq!(
                    answer.status,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {path}"
                );
                assert_eq!(
                    answer.header("x-error-code"),
                    Some("ReadOnly"),
                    "{method} {path}"
                );
            }
        }
    }
    let created = owner_get(&u, "/api/v1/models/ada/newone").await;
    assert_eq!(created.status, StatusCode::NOT_FOUND);
    let file = owner_get(&u, "/hf/ada/priv/resolve/main/f").await;
    assert_eq!(file.body, FILE);
}

#[tokio::test]
async fn unusual_methods_get_a_json_answer_and_no_data() {
    let u = world().await;
    let path = "/hf/ada/view/resolve/main/w.bin";
    let custom = Method::from_bytes(b"PROPFIND").unwrap();
    let mut bad = Vec::new();
    for method in [Method::OPTIONS, custom, Method::HEAD] {
        for route in [
            "/hf/api/models/ada/priv",
            "/hf/api/models/ada/priv/paths-info/main",
            path,
        ] {
            let answer = ask(&u.fx, method.clone(), route, Who::Anon).await;
            // The answer to a HEAD has no body, so only its headers can tell.
            let explained = if method == Method::HEAD {
                answer.header("x-error-code").is_some()
            } else {
                answer.is_json_error()
            };
            if answer.status.is_success() || !explained {
                bad.push(format!("{method} {route}: {}", answer.status));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[tokio::test]
async fn paging_and_limits_never_fail_the_server() {
    let u = world().await;
    let long = "a".repeat(10_000);
    let urls = [
        "/hf/api/models/ada/priv/commits/main?p=18446744073709551615&limit=100".to_owned(),
        "/hf/api/models/ada/priv/commits/main?p=99999999999999999999999999999&limit=1".to_owned(),
        "/hf/api/models/ada/priv/commits/main?limit=0".to_owned(),
        "/hf/api/models/ada/priv/commits/main?limit=101".to_owned(),
        "/hf/api/models/ada/priv/commits/main?limit=-1".to_owned(),
        "/hf/api/models/ada/priv/commits/main?limit=99999999999999999999999999999".to_owned(),
        "/hf/api/models/ada/priv/commits/main?p=-1".to_owned(),
        "/hf/api/models/ada/priv/tree/main?limit=0".to_owned(),
        "/hf/api/models/ada/priv/tree/main?limit=1001&recursive=true&expand=true".to_owned(),
        "/hf/api/models/ada/priv/tree/main?limit=99999999999999999999999&cursor=zzz".to_owned(),
        "/hf/api/models?limit=99999999999999999999999".to_owned(),
        "/hf/api/models?limit=0".to_owned(),
        "/hf/api/models?cursor=updated:99999999999999999999999".to_owned(),
        "/hf/api/models?cursor=updated:notanumber".to_owned(),
        format!("/hf/api/models?cursor={long}"),
        "/hf/api/models/ada/priv/tree/main?cursor=%FF%FE".to_owned(),
        "/hf/api/models?sort=lastModified&direction=sideways".to_owned(),
    ];
    for url in urls {
        let answer = owner_get(&u, &url).await;
        let code = answer.header("x-error-code");
        assert!(
            matches!(answer.status, StatusCode::OK | StatusCode::BAD_REQUEST),
            "{url}: {}",
            answer.status
        );
        assert_ne!(code, Some("InternalError"), "{url}");
    }
}

#[tokio::test]
async fn a_branch_never_takes_the_place_of_a_commit_id() {
    let u = users().await;
    push(&u, "m", "public", &[("f", FILE)]).await;
    assert_eq!(upload(&u.fx, &u.ada, "m", NOTES).await, StatusCode::CREATED);
    let m = manifest(u.ada_id, &[("f", NOTES)], Vec::new());
    let mut body = commit_body(&m, None);
    body["ref"] = json!(format!("refs/heads/{FORTY_DIGITS}"));
    let (status, value) = commit(&u.fx, &u.ada, "m", &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let reply = owner_get(&u, &format!("/hf/api/models/ada/m/revision/{FORTY_DIGITS}")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.header("x-error-code"), Some("RevisionNotFound"));
}

#[tokio::test]
async fn file_names_cannot_break_the_answer_headers() {
    let u = users().await;
    assert_eq!(
        create(&u.fx, &u.ada, "q", "public").await,
        StatusCode::CREATED
    );
    assert_eq!(upload(&u.fx, &u.ada, "q", NOTES).await, StatusCode::CREATED);
    let name = "a\"b;c\r\nSet-Cookie: x=1.txt";
    let m = manifest(u.ada_id, &[(name, NOTES)], Vec::new());
    let (status, _) = commit(&u.fx, &u.ada, "q", &commit_body(&m, None)).await;
    if status != StatusCode::CREATED {
        assert!(
            status.is_client_error(),
            "a refused name is a client error: {status}"
        );
        return;
    }
    let reply = owner_get(
        &u,
        "/hf/ada/q/resolve/main/a%22b%3Bc%0D%0ASet-Cookie%3A%20x%3D1.txt",
    )
    .await;
    assert!(reply.header("set-cookie").is_none());
    assert!(reply.status.is_success() || reply.is_json_error());
}

#[tokio::test]
async fn cursors_cannot_add_link_or_cookie_headers() {
    let u = users().await;
    for name in ["p1", "p2", "p3"] {
        push(&u, name, "public", &[("f", FILE)]).await;
    }
    let evil = "x%3E%3B+rel%3D%22next%22%2C+%3Chttp%3A%2F%2Fevil.example%3E%0D%0ASet-Cookie:+a%3Db";
    let urls = [
        format!("/hf/api/models?limit=1&cursor={evil}"),
        format!("/hf/api/models/ada/p1/tree/main?limit=1&recursive=true&cursor={evil}"),
        format!("/hf/api/models/ada/p1/commits/main?limit=1&p=0&x={evil}"),
        format!("/hf/api/models?limit=1&search={evil}"),
    ];
    for url in urls {
        let answer = owner_get(&u, &url).await;
        assert!(answer.header("set-cookie").is_none(), "{url}");
        if let Some(link) = answer.header("link") {
            assert_eq!(link.matches('<').count(), 1, "{url}: {link}");
            assert!(!link.contains("evil.example>"), "{url}: {link}");
        }
    }
}

#[tokio::test]
async fn a_session_cookie_gets_no_cross_origin_access_and_no_writes() {
    let u = world().await;
    let response = sign_in(&u.fx, "grace", PASSWORD, None).await;
    let value = session_value_of(&response).unwrap();
    let cross = [
        ("origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
    ];
    let who = Who::Cookie(&value);
    let whoami = ask_with(&u.fx, Method::GET, "/hf/api/whoami-v2", who, &cross, None).await;
    assert!(whoami.header("access-control-allow-origin").is_none());
    let paths_info = ask_with(
        &u.fx,
        Method::POST,
        "/hf/api/models/ada/priv/paths-info/main",
        who,
        &cross,
        Some(r#"{"paths":["f"]}"#),
    )
    .await;
    assert!(!paths_info.status.is_success());
    assert!(paths_info.header("access-control-allow-origin").is_none());
    let file = ask_with(
        &u.fx,
        Method::GET,
        "/hf/ada/view/resolve/main/f",
        who,
        &cross,
        None,
    )
    .await;
    assert!(file.header("access-control-allow-origin").is_none());
}
