// SPDX-License-Identifier: Apache-2.0
//! Account pages: log in, the account profile and password and personal access tokens. Each page
//! is a pure function over a plain view struct, so this crate never reads account data itself.

use maud::{html, Markup};

use crate::components::{
    banner, blank_slate, box_panel, checkbox_field_with_value, command_snippet, hidden_input,
    page_title, select_field, submit_button, text_field, BannerKind, ButtonVariant, CheckboxField,
    Field, SelectField,
};
use crate::icons;
use crate::identity::{external_sign_in_button, no_password_note};
use crate::layout::{logo, page_bare, page_for, Viewer};
use crate::notices::{notice_links, sign_in_service};

/// Every scope a personal access token can carry, in the order the form lists them.
pub const TOKEN_SCOPES: [&str; 6] = [
    "models:read",
    "models:write",
    "models:admin",
    "orgs:read",
    "orgs:admin",
    "tokens:manage",
];

/// Form fields of the account page, used to tell field errors from form-level ones.
const ACCOUNT_FIELDS: [&str; 5] = [
    "display_name",
    "email",
    "current_password",
    "new_password",
    "confirm_password",
];

/// Form fields of the token page, used to tell field errors from form-level ones.
const TOKEN_FIELDS: [&str; 4] = ["name", "scope", "namespaces", "expires_days"];

/// Token lifetimes offered in the expiry select, in days, shortest first.
const EXPIRY_CHOICES: [u32; 3] = [30, 90, 365];

/// The lifetime selected when it is offered.
const DEFAULT_EXPIRY_DAYS: u32 = 90;

/// Values and messages for the sign-in form.
#[derive(Debug, Clone, Copy)]
pub struct LoginForm<'a> {
    /// One message for the whole form. It never says which of the two fields was wrong.
    pub error: Option<&'a str>,
    /// Handle to put back in the field. The password is never put back.
    pub handle: &'a str,
    /// CSRF value for the hidden field.
    pub csrf: &'a str,
    /// Path to return to after signing in, sent as a hidden field when present.
    pub next: Option<&'a str>,
    /// Name of the external sign-in service, when one is configured. It adds a button below the
    /// form that starts a sign-in with that service.
    pub external: Option<&'a str>,
}

/// The profile fields of an account, as they are now.
#[derive(Debug, Clone, Copy)]
pub struct AccountView<'a> {
    /// Account handle, shown read-only.
    pub handle: &'a str,
    /// Name shown next to the account.
    pub display_name: &'a str,
    /// Contact address.
    pub email: &'a str,
    /// Whether the account has a password. Without one the password form is not offered.
    pub has_password: bool,
}

/// Outcome of the last form submit on a page: an optional success message and field errors.
#[derive(Debug, Clone, Copy, Default)]
pub struct FormNotice<'a> {
    /// Message shown in a success banner.
    pub success: Option<&'a str>,
    /// `(field name, message)` pairs. A name that matches no field is shown as a banner.
    pub errors: &'a [(&'a str, &'a str)],
}

/// One personal access token, without its secret.
#[derive(Debug, Clone, Copy)]
pub struct TokenRow<'a> {
    /// Token id, used in the revoke URL.
    pub id: &'a str,
    /// Name given when the token was created.
    pub name: &'a str,
    /// Scopes the token carries.
    pub scopes: &'a [String],
    /// Namespaces the token is limited to; empty means all namespaces.
    pub namespaces: &'a [String],
    /// Human-readable creation time.
    pub created_at: &'a str,
    /// Human-readable expiry time.
    pub expires_at: &'a str,
    /// Human-readable last use, or `None` when the token was never used.
    pub last_used_at: Option<&'a str>,
}

/// A token that was just created, shown once with its secret.
#[derive(Debug, Clone, Copy)]
pub struct NewTokenView<'a> {
    /// Name of the new token.
    pub name: &'a str,
    /// The secret itself. It is shown only on the page that created the token.
    pub secret: &'a str,
}

/// Sign-in page for anonymous visitors. Posts to `/login`.
#[must_use]
pub fn login_page(form: &LoginForm<'_>) -> Markup {
    let handle = Field {
        value: Some(form.handle),
        ..Field::new("handle", "Handle", "text", "username")
    };
    let password = Field::new("password", "Password", "password", "current-password");
    page_bare(
        "Log in",
        html! {
            div class="glass-backdrop" {
                section class="glass" aria-labelledby="login-heading" {
                    div class="glass-brand" {
                        (logo("logo-animated", 72))
                        span class="glass-wordmark" { "Kipu" }
                    }
                    div {
                        h1 id="login-heading" class="glass-heading" { "Log in to your registry." }
                        p class="glass-lede" { "Models, versions and tokens, in one place." }
                    }
                    @if let Some(message) = form.error {
                        (banner(BannerKind::Critical, message))
                    }
                    form method="post" action="/login" class="glass-form" {
                        (hidden_input("csrf", form.csrf))
                        @if let Some(next) = form.next {
                            (hidden_input("next", next))
                        }
                        (text_field(&handle))
                        (text_field(&password))
                        button type="submit" class="btn btn-primary glass-submit" { "Log in" }
                    }
                    @if let Some(name) = form.external {
                        (external_sign_in_button(form.next, name))
                    }
                    p class="glass-foot" { a href="/models" { "Browse models without logging in" } }
                }
                (notice_links())
            }
        },
    )
}

/// Account page: the read-only handle, the profile form and the password form.
#[must_use]
pub fn account_page(
    viewer: &Viewer<'_>,
    account: &AccountView<'_>,
    notice: &FormNotice<'_>,
) -> Markup {
    page_for(
        Some(viewer),
        "Account",
        html! {
            (page_title("Account"))
            (notice_banners(notice, &ACCOUNT_FIELDS))
            (box_panel("Profile", &profile_form(viewer, account, notice)))
            (box_panel("Password", &password_panel(viewer, account, notice)))
            (box_panel("Your data", &data_panel()))
        },
    )
}

/// Link to the personal data page, where the account is downloaded or erased.
fn data_panel() -> Markup {
    html! {
        p { "See what this registry stores about you, download a copy, or delete your account." }
        p { a href="/settings/privacy" { "Your data" } }
    }
}

/// Profile form: the handle as read-only text, then the display name and email.
fn profile_form(viewer: &Viewer<'_>, account: &AccountView<'_>, notice: &FormNotice<'_>) -> Markup {
    let display_name = with_error(
        Field {
            value: Some(account.display_name),
            ..Field::new("display_name", "Display name", "text", "name")
        },
        notice.errors,
    );
    let email = with_error(
        Field {
            value: Some(account.email),
            ..Field::new("email", "Email", "email", "email")
        },
        notice.errors,
    );
    html! {
        form method="post" action="/settings/profile" {
            (hidden_input("csrf", viewer.csrf))
            (handle_field(account.handle))
            (text_field(&display_name))
            (text_field(&email))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Save profile"))
            }
        }
    }
}

/// The handle as a read-only input, labelled like the editable fields.
fn handle_field(handle: &str) -> Markup {
    html! {
        div class="field" {
            label for="handle" { "Handle" }
            input class="input" id="handle" type="text" value=(handle) readonly
                aria-describedby="handle-hint";
            p class="field-hint" id="handle-hint" { "Read-only. Your handle identifies your account." }
        }
    }
}

/// The password panel: the form, or for an account without a password, a note on how it signs in.
fn password_panel(
    viewer: &Viewer<'_>,
    account: &AccountView<'_>,
    notice: &FormNotice<'_>,
) -> Markup {
    if account.has_password {
        password_form(viewer, notice)
    } else {
        no_password_note(sign_in_service().as_deref())
    }
}

/// Password form. No field is prefilled.
fn password_form(viewer: &Viewer<'_>, notice: &FormNotice<'_>) -> Markup {
    let current = with_error(
        Field::new(
            "current_password",
            "Current password",
            "password",
            "current-password",
        ),
        notice.errors,
    );
    let replacement = with_error(
        Field {
            hint: Some("At least 12 characters."),
            ..Field::new("new_password", "New password", "password", "new-password")
        },
        notice.errors,
    );
    let confirm = with_error(
        Field::new(
            "confirm_password",
            "Confirm new password",
            "password",
            "new-password",
        ),
        notice.errors,
    );
    html! {
        form method="post" action="/settings/password" {
            (hidden_input("csrf", viewer.csrf))
            (text_field(&current))
            (text_field(&replacement))
            (text_field(&confirm))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Change password"))
            }
        }
    }
}

/// Tokens page: the one-time secret of a new token, the token list and the create form.
#[must_use]
pub fn tokens_page(
    viewer: &Viewer<'_>,
    tokens: &[TokenRow<'_>],
    created: Option<&NewTokenView<'_>>,
    notice: &FormNotice<'_>,
    max_days: u32,
) -> Markup {
    page_for(
        Some(viewer),
        "Settings",
        html! {
            (page_title("Settings"))
            p class="muted" {
                "Tokens let scripts and the command line act as your account, within the scopes you choose."
            }
            @if let Some(new) = created {
                (created_box(new))
            }
            (notice_banners(notice, &TOKEN_FIELDS))
            (box_panel("Your tokens", &token_list(tokens, viewer.csrf)))
            (box_panel("Create a token", &create_form(viewer.csrf, notice, max_days)))
        },
    )
}

/// The success banner and the secret of a token that was just created.
fn created_box(new: &NewTokenView<'_>) -> Markup {
    html! {
        section class="token-created" aria-label="New token" {
            (banner(
                BannerKind::Success,
                &format!("Token {} was created. Copy this token now. It is shown once.", new.name),
            ))
            (command_snippet(new.secret))
        }
    }
}

/// The token list, or a blank slate when there are no tokens.
fn token_list(tokens: &[TokenRow<'_>], csrf: &str) -> Markup {
    html! {
        @if tokens.is_empty() {
            (blank_slate(
                &icons::info(),
                "No tokens yet",
                "Create a token below to use the API or the command line.",
                &html! {},
            ))
        } @else {
            ul class="token-list" {
                @for token in tokens {
                    (token_item(token, csrf))
                }
            }
        }
    }
}

/// One token: its details and a revoke button named after it.
fn token_item(token: &TokenRow<'_>, csrf: &str) -> Markup {
    html! {
        li class="token-row" {
            h3 class="token-name" { (token.name) }
            dl class="token-meta" {
                dt { "Scopes" }
                dd { (joined(token.scopes, "none")) }
                dt { "Namespaces" }
                dd { (joined(token.namespaces, "all namespaces")) }
                dt { "Created" }
                dd { (token.created_at) }
                dt { "Expires" }
                dd { (token.expires_at) }
                dt { "Last used" }
                dd { (token.last_used_at.unwrap_or("never")) }
            }
            (revoke_form(token, csrf))
        }
    }
}

/// Revoke form for one token. The button's accessible name includes the token name.
fn revoke_form(token: &TokenRow<'_>, csrf: &str) -> Markup {
    let action = format!("/settings/tokens/{}/revoke", token.id);
    let label = format!("Revoke {}", token.name);
    html! {
        form method="post" action=(action) class="token-actions" {
            (hidden_input("csrf", csrf))
            button type="submit" class="btn btn-danger" aria-label=(label) { "Revoke" }
        }
    }
}

/// Create form for a new token.
fn create_form(csrf: &str, notice: &FormNotice<'_>, max_days: u32) -> Markup {
    let name = with_error(
        Field::new("name", "Token name", "text", "off"),
        notice.errors,
    );
    let namespaces = with_error(
        Field {
            hint: Some("Comma-separated; empty means all"),
            ..Field::new("namespaces", "Namespaces", "text", "off")
        },
        notice.errors,
    );
    html! {
        form method="post" action="/settings/tokens" {
            (hidden_input("csrf", csrf))
            (text_field(&name))
            (scope_fieldset(notice))
            (text_field(&namespaces))
            (expiry_select(notice, max_days))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Create token"))
            }
        }
    }
}

/// One checkbox per token scope, grouped under a Scopes legend.
fn scope_fieldset(notice: &FormNotice<'_>) -> Markup {
    let error = error_of(notice.errors, "scope");
    html! {
        fieldset class="field-group" aria-describedby=[error.map(|_| "scope-error")] {
            legend { "Scopes" }
            @for scope in TOKEN_SCOPES {
                (scope_checkbox(scope))
            }
            @if let Some(message) = error {
                p class="field-error" id="scope-error" { (message) }
            }
        }
    }
}

/// A checkbox that submits its scope string as the value of `scope`.
fn scope_checkbox(scope: &str) -> Markup {
    let id = format!("scope-{}", scope.replace(':', "-"));
    checkbox_field_with_value(
        &CheckboxField {
            id: &id,
            label: scope,
            name: "scope",
            checked: false,
            hint: None,
        },
        scope,
    )
}

/// Lifetime select, filtered to what the instance allows.
fn expiry_select(notice: &FormNotice<'_>, max_days: u32) -> Markup {
    let (allowed, default) = expiry_days(max_days);
    let labels: Vec<(String, String)> = allowed
        .iter()
        .map(|days| (days.to_string(), days_label(*days)))
        .collect();
    let options: Vec<(&str, &str)> = labels
        .iter()
        .map(|(value, label)| (value.as_str(), label.as_str()))
        .collect();
    let selected = default.to_string();
    let hint = format!("The longest lifetime this instance allows is {max_days} days.");
    select_field(&SelectField {
        id: "expires_days",
        label: "Expires after",
        name: "expires_days",
        options: options.as_slice(),
        selected: Some(selected.as_str()),
        hint: Some(hint.as_str()),
        error: error_of(notice.errors, "expires_days"),
    })
}

/// The lifetimes offered for a token, and the one selected by default. The standard choices
/// that do not exceed `max_days` are offered; if none fit, `max_days` alone is. The default is
/// 90 days when offered, otherwise the longest offered lifetime.
fn expiry_days(max_days: u32) -> (Vec<u32>, u32) {
    let fitting: Vec<u32> = EXPIRY_CHOICES
        .iter()
        .copied()
        .filter(|days| *days <= max_days)
        .collect();
    let allowed = if fitting.is_empty() {
        vec![max_days]
    } else {
        fitting
    };
    let default = if allowed.contains(&DEFAULT_EXPIRY_DAYS) {
        DEFAULT_EXPIRY_DAYS
    } else {
        allowed.iter().copied().max().unwrap_or(max_days)
    };
    (allowed, default)
}

/// Label for a lifetime in days.
fn days_label(days: u32) -> String {
    if days == 1 {
        "1 day".to_owned()
    } else {
        format!("{days} days")
    }
}

/// The message for the named field, if the notice has one.
pub(crate) fn error_of<'a>(errors: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    errors
        .iter()
        .find(|(field, _)| *field == name)
        .map(|(_, message)| *message)
}

/// The field with its error message, if the notice names it.
pub(crate) fn with_error<'a>(field: Field<'a>, errors: &[(&str, &'a str)]) -> Field<'a> {
    Field {
        error: error_of(errors, field.name),
        ..field
    }
}

/// Success banner, a summary when any field has an error, and a banner for each error whose
/// field is not one of `known`, so that form-level errors are never dropped.
pub(crate) fn notice_banners(notice: &FormNotice<'_>, known: &[&str]) -> Markup {
    let any_field_error = notice.errors.iter().any(|(name, _)| known.contains(name));
    html! {
        @if let Some(success) = notice.success {
            (banner(BannerKind::Success, success))
        }
        @if any_field_error {
            (banner(BannerKind::Critical, "Correct the fields marked below."))
        }
        @for (name, message) in notice.errors {
            @if !known.contains(name) {
                (banner(BannerKind::Critical, message))
            }
        }
    }
}

/// Values joined with commas, or `empty` when there are none.
fn joined(items: &[String], empty: &str) -> String {
    if items.is_empty() {
        empty.to_owned()
    } else {
        items.join(", ")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::layout::{assert_bare_document_rules, assert_document_rules};

    /// A hostile string that must reach the page escaped and never raw.
    const PAYLOAD: &str = "<script>alert(1)</script>";
    /// The same payload after escaping.
    const ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
    /// A token secret, used to check where it is shown.
    const SECRET: &str = "kipu_tok_SECRET_VALUE_123";

    pub(crate) fn member() -> Viewer<'static> {
        Viewer {
            handle: "ada",
            instance_admin: false,
            csrf: "csrf-abc",
        }
    }

    pub(crate) fn no_notice() -> FormNotice<'static> {
        FormNotice {
            success: None,
            errors: &[],
        }
    }

    fn account() -> AccountView<'static> {
        AccountView {
            handle: "ada",
            display_name: "Ada Lovelace",
            email: "ada@example.org",
            has_password: true,
        }
    }

    fn token_row<'a>(scopes: &'a [String], namespaces: &'a [String]) -> TokenRow<'a> {
        TokenRow {
            id: "tok_1",
            name: "build-bot",
            scopes,
            namespaces,
            created_at: "2026-12-01",
            expires_at: "2027-03-01",
            last_used_at: None,
        }
    }

    /// The text of every `<form` block, from its opening tag to `</form>`.
    fn form_blocks(html: &str) -> Vec<&str> {
        html.split("<form")
            .skip(1)
            .map(|rest| rest.split("</form>").next().unwrap_or_default())
            .collect()
    }

    /// Every form on the page carries the CSRF value in a hidden field.
    fn assert_csrf_on_every_form(html: &str, csrf: &str) {
        let blocks = form_blocks(html);
        assert!(!blocks.is_empty(), "no forms on the page");
        for block in blocks {
            let field = format!("name=\"csrf\" value=\"{csrf}\"");
            assert!(block.contains(&field), "form without csrf: {block}");
        }
    }

    /// No password input has a value attribute.
    fn assert_no_prefilled_passwords(html: &str) {
        for (start, _) in html.match_indices("<input") {
            let tag = html[start..].split('>').next().unwrap_or_default();
            if tag.contains("type=\"password\"") {
                assert!(!tag.contains(" value="), "prefilled password: {tag}");
            }
        }
    }

    /// The raw payload never appears in markup.
    fn assert_no_raw_payload(html: &str) {
        assert!(!html.contains("<script>alert(1)"), "unescaped payload");
    }

    #[test]
    fn login_page_is_a_full_document_that_posts_to_login() {
        let out = login_page(&LoginForm {
            error: None,
            handle: "ada",
            csrf: "csrf-abc",
            next: None,
            external: None,
        })
        .into_string();
        assert!(out.contains("<title>Log in - Kipu</title>"));
        assert_bare_document_rules(&out);
        assert!(out.contains("<form method=\"post\" action=\"/login\" class=\"glass-form\">"));
        assert!(out.contains("value=\"ada\""));
        assert!(out.contains("autocomplete=\"username\""));
        assert!(out.contains("autocomplete=\"current-password\""));
        assert_csrf_on_every_form(&out, "csrf-abc");
        assert_no_prefilled_passwords(&out);
        assert!(!out.contains("name=\"next\""));
    }

    #[test]
    fn login_is_a_glass_card_with_the_animated_mark_and_no_site_chrome() {
        let out = login_page(&LoginForm {
            error: None,
            handle: "",
            csrf: "c",
            next: None,
            external: None,
        })
        .into_string();
        assert!(out.contains("class=\"glass\""));
        assert!(out.contains("src=\"/static/logo-animated.svg\""));
        assert!(out.contains("src=\"/static/logo-dark-animated.svg\""));
        assert!(out.contains("<span class=\"glass-wordmark\">Kipu</span>"));
        assert!(out.contains("Log in</button>"));
        assert!(!out.contains("<header") && !out.contains("<nav"));
        assert!(
            !out.contains("void-dust"),
            "the log in page has no dust background"
        );
    }

    #[test]
    fn login_shows_one_alert_and_returns_next_only_when_given() {
        let out = login_page(&LoginForm {
            error: Some("Handle or password is incorrect."),
            handle: "ada",
            csrf: "c",
            next: Some("/settings/tokens"),
            external: None,
        })
        .into_string();
        assert_eq!(out.matches("role=\"alert\"").count(), 1);
        assert!(out.contains("Handle or password is incorrect."));
        assert!(out.contains("name=\"next\" value=\"/settings/tokens\""));
    }

    #[test]
    fn login_escapes_handle_error_and_next() {
        let out = login_page(&LoginForm {
            error: Some(PAYLOAD),
            handle: PAYLOAD,
            csrf: "c",
            next: Some(PAYLOAD),
            external: None,
        })
        .into_string();
        assert_bare_document_rules(&out);
        assert_no_raw_payload(&out);
        assert!(out.contains(ESCAPED));
    }

    #[test]
    fn login_page_offers_no_account_links_beyond_the_form() {
        let out = login_page(&LoginForm {
            error: None,
            handle: "",
            csrf: "c",
            next: None,
            external: None,
        })
        .into_string();
        assert!(out.contains("action=\"/login\""));
        assert!(!out.contains("/settings/"));
        assert!(!out.contains("action=\"/logout\""));
    }

    #[test]
    fn account_page_shows_handle_read_only_and_prefills_profile() {
        let out = account_page(&member(), &account(), &no_notice()).into_string();
        assert!(out.contains("<title>Account - Kipu</title>"));
        assert_document_rules(&out);
        assert!(out.contains("value=\"ada\" readonly aria-describedby=\"handle-hint\""));
        assert!(out.contains("value=\"Ada Lovelace\""));
        assert!(out.contains("value=\"ada@example.org\""));
        assert!(out.contains("action=\"/settings/profile\""));
        assert!(out.contains("action=\"/settings/password\""));
        assert!(out.contains("autocomplete=\"name\""));
    }

    #[test]
    fn account_forms_carry_csrf_and_no_password_is_prefilled() {
        let out = account_page(&member(), &account(), &no_notice()).into_string();
        assert_csrf_on_every_form(&out, "csrf-abc");
        assert_no_prefilled_passwords(&out);
        assert!(out.contains("autocomplete=\"current-password\""));
        assert_eq!(out.matches("autocomplete=\"new-password\"").count(), 2);
    }

    #[test]
    fn account_page_offers_no_sign_in_link() {
        let out = account_page(&member(), &account(), &no_notice()).into_string();
        assert!(!out.contains("href=\"/login\""));
    }

    #[test]
    fn account_without_a_password_has_no_password_form() {
        let no_password = AccountView {
            has_password: false,
            ..account()
        };
        let out = account_page(&member(), &no_password, &no_notice()).into_string();
        assert_document_rules(&out);
        assert!(!out.contains("action=\"/settings/password\""));
        assert!(!out.contains("type=\"password\""));
        assert!(out.contains("Your account has no password."));
        assert!(
            !out.contains("You sign in with"),
            "no service is configured"
        );
    }

    #[tokio::test]
    async fn account_without_a_password_names_the_external_service() {
        use crate::notices::{with_notices, SiteNotices};
        use std::sync::Arc;
        let notices = SiteNotices {
            sign_in_service: Some("Acme <SSO>".to_owned()),
            ..SiteNotices::default()
        };
        let no_password = AccountView {
            has_password: false,
            ..account()
        };
        let out = with_notices(Arc::new(notices), async {
            account_page(&member(), &no_password, &no_notice()).into_string()
        })
        .await;
        assert!(out.contains("Your account has no password. You sign in with Acme &lt;SSO&gt;."));
        assert!(!out.contains("action=\"/settings/password\""));
    }

    #[test]
    fn account_page_links_to_the_personal_data_page() {
        let out = account_page(&member(), &account(), &no_notice()).into_string();
        assert!(out.contains("<a href=\"/settings/privacy\">Your data</a>"));
    }

    #[tokio::test]
    async fn login_card_shows_notice_links_only_inside_a_scope() {
        use crate::notices::{with_notices, SiteNotices};
        use std::sync::Arc;
        let notices = SiteNotices {
            terms_url: Some("https://example.org/terms".to_owned()),
            ..SiteNotices::default()
        };
        let render = || {
            login_page(&LoginForm {
                error: None,
                handle: "",
                csrf: "c",
                next: None,
                external: None,
            })
            .into_string()
        };
        let inside = with_notices(Arc::new(notices), async { render() }).await;
        let card_end = inside.find("class=\"glass-foot\"").expect("card");
        let notes = inside.find("aria-label=\"Notices\"").expect("notices");
        assert!(card_end < notes, "the links sit under the card");
        assert!(inside.contains("href=\"https://example.org/terms\""));
        assert!(!render().contains("aria-label=\"Notices\""));
    }

    #[test]
    fn account_success_banner_shows_only_when_set() {
        let notice = FormNotice {
            success: Some("Profile saved."),
            errors: &[],
        };
        let with = account_page(&member(), &account(), &notice).into_string();
        assert!(with.contains("Profile saved."));
        assert!(with.contains("role=\"status\""));
        let without = account_page(&member(), &account(), &no_notice()).into_string();
        assert!(!without.contains("Profile saved."));
    }

    #[test]
    fn account_field_errors_mark_their_inputs() {
        let errors = [
            ("email", "Enter a valid email address."),
            ("current_password", "Current password is wrong."),
        ];
        let notice = FormNotice {
            success: None,
            errors: &errors,
        };
        let out = account_page(&member(), &account(), &notice).into_string();
        assert!(out.contains("id=\"email-error\""));
        assert!(out.contains("Enter a valid email address."));
        assert!(out.contains("Current password is wrong."));
        assert_eq!(out.matches("aria-invalid=\"true\"").count(), 2);
        assert!(out.contains("Correct the fields marked below."));
    }

    #[test]
    fn account_form_level_error_is_shown_as_a_banner() {
        let errors = [("csrf", "Your session expired. Reload the page.")];
        let notice = FormNotice {
            success: None,
            errors: &errors,
        };
        let out = account_page(&member(), &account(), &notice).into_string();
        assert!(out.contains("Your session expired. Reload the page."));
        assert!(out.contains("role=\"alert\""));
    }

    #[test]
    fn account_escapes_every_user_supplied_string() {
        let hostile = AccountView {
            handle: PAYLOAD,
            display_name: PAYLOAD,
            email: PAYLOAD,
            has_password: true,
        };
        let errors = [
            ("display_name", PAYLOAD),
            ("email", PAYLOAD),
            ("current_password", PAYLOAD),
            ("csrf", PAYLOAD),
        ];
        let notice = FormNotice {
            success: Some(PAYLOAD),
            errors: &errors,
        };
        let viewer = Viewer {
            handle: PAYLOAD,
            ..member()
        };
        let out = account_page(&viewer, &hostile, &notice).into_string();
        assert_document_rules(&out);
        assert_no_raw_payload(&out);
        assert!(out.contains(ESCAPED));
    }

    #[test]
    fn tokens_page_lists_scopes_namespaces_and_never_used() {
        let scopes = vec!["models:read".to_owned(), "orgs:read".to_owned()];
        let rows = [token_row(&scopes, &[])];
        let out = tokens_page(&member(), &rows, None, &no_notice(), 365).into_string();
        assert!(out.contains("<title>Settings - Kipu</title>"));
        assert_document_rules(&out);
        assert!(out.contains("models:read, orgs:read"));
        assert!(out.contains("all namespaces"));
        assert!(out.contains("never"));
        assert!(out.contains("2027-03-01"));
        assert_csrf_on_every_form(&out, "csrf-abc");
    }

    #[test]
    fn revoke_button_is_named_after_its_token() {
        let scopes = vec!["models:read".to_owned()];
        let namespaces = vec!["acme".to_owned()];
        let rows = [token_row(&scopes, &namespaces)];
        let out = tokens_page(&member(), &rows, None, &no_notice(), 365).into_string();
        assert!(out.contains("action=\"/settings/tokens/tok_1/revoke\""));
        assert!(out.contains("aria-label=\"Revoke build-bot\""));
        assert!(out.contains("acme"));
    }

    #[test]
    fn tokens_page_shows_blank_slate_when_there_are_none() {
        let out = tokens_page(&member(), &[], None, &no_notice(), 365).into_string();
        assert!(out.contains("No tokens yet"));
        assert!(!out.contains("token-list"));
    }

    #[test]
    fn secret_appears_only_inside_the_created_box() {
        let created = NewTokenView {
            name: "build-bot",
            secret: SECRET,
        };
        let out = tokens_page(&member(), &[], Some(&created), &no_notice(), 365).into_string();
        assert!(out.contains("Copy this token now. It is shown once."));
        let start = out.find("token-created").expect("created box present");
        let end = start + out[start..].find("</section>").expect("box closes");
        let positions: Vec<usize> = out.match_indices(SECRET).map(|(at, _)| at).collect();
        assert!(!positions.is_empty(), "secret not shown");
        assert!(positions.iter().all(|&at| at > start && at < end));
    }

    #[test]
    fn secret_is_absent_when_no_token_was_just_created() {
        let scopes = vec!["models:read".to_owned()];
        let rows = [token_row(&scopes, &[])];
        let out = tokens_page(&member(), &rows, None, &no_notice(), 365).into_string();
        assert!(!out.contains(SECRET));
        assert!(!out.contains("token-created"));
    }

    #[test]
    fn create_form_offers_every_scope_as_a_checkbox_value() {
        let out = tokens_page(&member(), &[], None, &no_notice(), 365).into_string();
        assert_eq!(out.matches("name=\"scope\"").count(), TOKEN_SCOPES.len());
        for scope in TOKEN_SCOPES {
            assert!(
                out.contains(&format!("value=\"{scope}\"")),
                "missing {scope}"
            );
        }
        assert!(out.contains("<legend>Scopes</legend>"));
        assert!(out.contains("Comma-separated; empty means all"));
    }

    #[test]
    fn scope_error_is_described_on_the_fieldset() {
        let errors = [("scope", "Choose at least one scope.")];
        let notice = FormNotice {
            success: None,
            errors: &errors,
        };
        let out = tokens_page(&member(), &[], None, &notice, 365).into_string();
        assert!(out.contains("aria-describedby=\"scope-error\""));
        assert!(out.contains("Choose at least one scope."));
    }

    #[test]
    fn expiry_defaults_to_ninety_days_when_it_fits() {
        let out = tokens_page(&member(), &[], None, &no_notice(), 365).into_string();
        assert!(out.contains("<option value=\"30\">"));
        assert!(out.contains("<option value=\"90\" selected>"));
        assert!(out.contains("<option value=\"365\">"));
    }

    #[test]
    fn expiry_offers_only_choices_within_the_instance_limit() {
        let out = tokens_page(&member(), &[], None, &no_notice(), 60).into_string();
        assert!(out.contains("<option value=\"30\" selected>"));
        assert!(!out.contains("value=\"90\""));
        assert!(!out.contains("value=\"365\""));
        assert!(out.contains("The longest lifetime this instance allows is 60 days."));
    }

    #[test]
    fn expiry_offers_the_limit_alone_when_no_choice_fits() {
        assert_eq!(expiry_days(365), (vec![30, 90, 365], 90));
        assert_eq!(expiry_days(90), (vec![30, 90], 90));
        assert_eq!(expiry_days(60), (vec![30], 30));
        assert_eq!(expiry_days(10), (vec![10], 10));
        assert_eq!(expiry_days(0), (vec![0], 0));
        assert_eq!(days_label(1), "1 day");
        assert_eq!(days_label(10), "10 days");
    }

    #[test]
    fn tokens_page_escapes_every_user_supplied_string() {
        let scopes = vec![PAYLOAD.to_owned()];
        let namespaces = vec![PAYLOAD.to_owned()];
        let row = TokenRow {
            id: PAYLOAD,
            name: PAYLOAD,
            scopes: &scopes,
            namespaces: &namespaces,
            created_at: PAYLOAD,
            expires_at: PAYLOAD,
            last_used_at: Some(PAYLOAD),
        };
        let created = NewTokenView {
            name: PAYLOAD,
            secret: "secret-without-markup",
        };
        let errors = [("name", PAYLOAD), ("scope", PAYLOAD), ("csrf", PAYLOAD)];
        let notice = FormNotice {
            success: Some(PAYLOAD),
            errors: &errors,
        };
        let viewer = Viewer {
            handle: PAYLOAD,
            ..member()
        };
        let out = tokens_page(&viewer, &[row], Some(&created), &notice, 365).into_string();
        assert_document_rules(&out);
        assert_no_raw_payload(&out);
        assert!(out.contains(ESCAPED));
    }

    #[test]
    fn form_blocks_split_each_form_out() {
        let html = "<form a>x</form><p></p><form b>y</form>";
        assert_eq!(form_blocks(html), vec![" a>x", " b>y"]);
    }

    #[test]
    fn password_check_rejects_a_prefilled_password() {
        let result = std::panic::catch_unwind(|| {
            assert_no_prefilled_passwords(r#"<input type="password" name="p" value="secret">"#);
        });
        assert!(result.is_err());
    }
}
