// SPDX-License-Identifier: Apache-2.0
//! Site notices: the operator's privacy, terms and abuse contact links. The links are carried
//! by a task-local scope so the footer can render them without threading the configuration
//! through every page.

use std::future::Future;
use std::sync::Arc;

use maud::{html, Markup};

/// Links the operator publishes about the instance. Each one is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteNotices {
    /// Address of the privacy notice, an `http` or `https` URL.
    pub privacy_url: Option<String>,
    /// Address of the terms of use, an `http` or `https` URL.
    pub terms_url: Option<String>,
    /// Where to report content: an email address or an `http` or `https` URL.
    pub abuse_contact: Option<String>,
    /// Name of the external sign-in service, as the sign-in button calls it. Set only when the
    /// operator has configured one.
    pub sign_in_service: Option<String>,
}

tokio::task_local! {
    static CURRENT: Arc<SiteNotices>;
}

/// Runs `inner` with `notices` in scope, so that every page rendered while it runs shows the
/// links. Scopes do not leak into other tasks or into a neighbouring scope in the same runtime.
pub async fn with_notices<F: Future>(notices: Arc<SiteNotices>, inner: F) -> F::Output {
    CURRENT.scope(notices, inner).await
}

/// The notice links of the current scope, in a navigation landmark. Empty markup outside a
/// scope, or when the scope has no link set.
pub(crate) fn notice_links() -> Markup {
    let current = CURRENT.try_with(|notices| links(notices));
    current.unwrap_or_else(|_| html! {})
}

/// The navigation for one set of notices; empty markup when none of the links is set.
fn links(notices: &SiteNotices) -> Markup {
    let privacy = notices
        .privacy_url
        .as_deref()
        .map(|url| ("Privacy", url.to_owned()));
    let terms = notices
        .terms_url
        .as_deref()
        .map(|url| ("Terms", url.to_owned()));
    let report = notices
        .abuse_contact
        .as_deref()
        .map(|contact| ("Report content", contact_href(contact)));
    let items: Vec<(&str, String)> = [privacy, terms, report].into_iter().flatten().collect();
    if items.is_empty() {
        return html! {};
    }
    html! {
        nav class="notices" aria-label="Notices" {
            ul {
                @for (label, href) in &items {
                    li { a href=(href) rel="noopener noreferrer nofollow" { (label) } }
                }
            }
        }
    }
}

/// The name of the external sign-in service of the current scope, or `None` outside a scope or
/// when no service is configured.
pub(crate) fn sign_in_service() -> Option<String> {
    CURRENT
        .try_with(|notices| notices.sign_in_service.clone())
        .ok()
        .flatten()
}

/// The link target for a contact value: a bare address becomes a `mailto:` link, anything
/// else is used as the URL it already is.
pub(crate) fn contact_href(contact: &str) -> String {
    if contact.contains('@') && !contact.contains("://") {
        format!("mailto:{contact}")
    } else {
        contact.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> SiteNotices {
        SiteNotices {
            privacy_url: Some("https://example.org/privacy".to_owned()),
            terms_url: Some("https://example.org/terms".to_owned()),
            abuse_contact: Some("abuse@example.org".to_owned()),
            sign_in_service: None,
        }
    }

    #[tokio::test]
    async fn links_are_shown_inside_a_scope() {
        let out = with_notices(Arc::new(full()), async { notice_links().into_string() }).await;
        assert!(out.contains(r#"<nav class="notices" aria-label="Notices">"#));
        assert!(out.contains(r#"href="https://example.org/privacy""#));
        assert!(out.contains(r#"href="https://example.org/terms""#));
        assert!(out.contains(">Privacy</a>"));
        assert!(out.contains(">Terms</a>"));
        assert!(out.contains(">Report content</a>"));
        assert_eq!(
            out.matches("rel=\"noopener noreferrer nofollow\"").count(),
            3
        );
    }

    #[tokio::test]
    async fn sign_in_service_is_read_only_inside_a_scope() {
        let notices = SiteNotices {
            sign_in_service: Some("Acme SSO".to_owned()),
            ..SiteNotices::default()
        };
        let inside = with_notices(Arc::new(notices), async { sign_in_service() }).await;
        assert_eq!(inside.as_deref(), Some("Acme SSO"));
        // The footer links do not change: the service name is not a notice link.
        let links = with_notices(
            Arc::new(SiteNotices {
                sign_in_service: Some("Acme SSO".to_owned()),
                ..SiteNotices::default()
            }),
            async { notice_links().into_string() },
        )
        .await;
        assert_eq!(links, "");
        assert_eq!(sign_in_service(), None);
    }

    #[tokio::test]
    async fn links_are_absent_outside_a_scope() {
        assert_eq!(notice_links().into_string(), "");
    }

    #[tokio::test]
    async fn nothing_is_rendered_when_no_link_is_set() {
        let out = with_notices(Arc::new(SiteNotices::default()), async {
            notice_links().into_string()
        })
        .await;
        assert_eq!(out, "");
    }

    #[tokio::test]
    async fn only_the_set_links_appear() {
        let notices = SiteNotices {
            terms_url: Some("https://example.org/terms".to_owned()),
            ..SiteNotices::default()
        };
        let out = with_notices(Arc::new(notices), async { notice_links().into_string() }).await;
        assert!(out.contains(">Terms</a>"));
        assert!(!out.contains(">Privacy</a>"));
        assert!(!out.contains("Report content"));
    }

    #[tokio::test]
    async fn bare_address_becomes_a_mailto_link() {
        let notices = SiteNotices {
            abuse_contact: Some("abuse@example.org".to_owned()),
            ..SiteNotices::default()
        };
        let out = with_notices(Arc::new(notices), async { notice_links().into_string() }).await;
        assert!(out.contains(r#"href="mailto:abuse@example.org""#));
    }

    #[tokio::test]
    async fn contact_url_is_used_as_it_is() {
        let notices = SiteNotices {
            abuse_contact: Some("https://example.org/report".to_owned()),
            ..SiteNotices::default()
        };
        let out = with_notices(Arc::new(notices), async { notice_links().into_string() }).await;
        assert!(out.contains(r#"href="https://example.org/report""#));
        assert!(!out.contains("mailto:"));
    }

    #[tokio::test]
    async fn values_are_escaped() {
        let notices = SiteNotices {
            privacy_url: Some("https://example.org/?a=\"b\"&<c>".to_owned()),
            ..SiteNotices::default()
        };
        let out = with_notices(Arc::new(notices), async { notice_links().into_string() }).await;
        assert!(
            !out.contains("\"b\""),
            "quotes must not break the attribute"
        );
        assert!(!out.contains("<c>"));
        assert!(out.contains("&lt;c&gt;"));
        assert!(out.contains("&quot;b&quot;"));
    }

    #[tokio::test]
    async fn two_scopes_in_one_runtime_do_not_mix() {
        let first = SiteNotices {
            privacy_url: Some("https://first.example/privacy".to_owned()),
            ..SiteNotices::default()
        };
        let second = SiteNotices {
            privacy_url: Some("https://second.example/privacy".to_owned()),
            ..SiteNotices::default()
        };
        let (a, b) = tokio::join!(
            with_notices(Arc::new(first), async {
                tokio::task::yield_now().await;
                notice_links().into_string()
            }),
            with_notices(Arc::new(second), async {
                tokio::task::yield_now().await;
                notice_links().into_string()
            }),
        );
        assert!(a.contains("https://first.example/privacy"));
        assert!(!a.contains("second.example"));
        assert!(b.contains("https://second.example/privacy"));
        assert!(!b.contains("first.example"));
    }
}
