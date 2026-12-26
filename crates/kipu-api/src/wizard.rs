// SPDX-License-Identifier: Apache-2.0
//! The setup wizard page and the shapes of the unlock and setup forms.
//!
//! The page is composed from kipu-web components, so this crate writes no HTML. Blank fields
//! take the documented defaults.

use kipu_web::components::{
    banner, checkbox_field, compose, form, hidden_input, page_title, select_field, submit_button,
    text_field, BannerKind, ButtonVariant, CheckboxField, Field, SelectField, VISIBILITY_CHOICES,
};
use kipu_web::layout;
use kipu_web::Markup;
use serde::Deserialize;

use crate::validate::FieldError;

/// Body of `POST /unlock`.
#[derive(Deserialize)]
pub(crate) struct UnlockForm {
    /// The one-time setup token, as typed.
    pub(crate) token: Option<String>,
    /// The CSRF value from the hidden field.
    pub(crate) csrf: Option<String>,
}

/// Body of `POST /setup`: the token and CSRF values plus every wizard field.
#[derive(Deserialize)]
pub(crate) struct SetupForm {
    /// The one-time setup token, carried from the unlock step.
    pub(crate) token: Option<String>,
    /// The CSRF value from the hidden field.
    pub(crate) csrf: Option<String>,
    /// Administrator handle.
    pub(crate) handle: Option<String>,
    /// Administrator email.
    pub(crate) email: Option<String>,
    /// Administrator password.
    pub(crate) password: Option<String>,
    /// Password, typed again.
    pub(crate) password_confirm: Option<String>,
    /// Public base URL; blank keeps the configured one.
    pub(crate) base_url: Option<String>,
    /// Anonymous access checkbox; absent when unticked.
    pub(crate) anonymous_access: Option<String>,
    /// `admins` or `members`; blank is `admins`.
    pub(crate) org_creation: Option<String>,
    /// Visibility level; blank is `private`.
    pub(crate) default_visibility: Option<String>,
}

/// The wizard page. `token` and `csrf` go into hidden fields, `errors` are shown beside their
/// fields, `default_base` is the base URL that a blank field keeps, and `values` puts earlier
/// answers back after a failed submit. Passwords are never put back.
#[must_use]
pub(crate) fn page(
    token: &str,
    csrf: &str,
    errors: &[FieldError],
    default_base: &str,
    values: Option<&SetupForm>,
) -> String {
    let base_hint = format!("Leave blank to keep {default_base}.");
    let mut fields = text_fields(&base_hint, errors, values);
    fields.extend(choice_fields(errors, values));
    fields.push(hidden_input("token", token));
    fields.push(hidden_input("csrf", csrf));
    fields.push(submit_button(
        ButtonVariant::Primary,
        "Create administrator",
    ));
    let mut parts = vec![page_title("Create the first administrator")];
    if !errors.is_empty() {
        parts.push(banner(
            BannerKind::Critical,
            "Correct the fields marked below.",
        ));
    }
    parts.push(form("/setup", &compose(&fields)));
    layout::page("Set up Kipu", compose(&parts)).into_string()
}

/// The five text inputs. Passwords carry no value.
fn text_fields(base_hint: &str, errors: &[FieldError], values: Option<&SetupForm>) -> Vec<Markup> {
    let typed = |pick: fn(&SetupForm) -> Option<&str>| values.and_then(pick);
    let fields = [
        Field {
            hint: Some("Letters, digits and hyphens. Becomes your namespace."),
            value: typed(|v| v.handle.as_deref()),
            ..Field::new("handle", "Administrator handle", "text", "username")
        },
        Field {
            hint: Some("Contact address for account notices."),
            value: typed(|v| v.email.as_deref()),
            ..Field::new("email", "Email", "email", "email")
        },
        Field {
            hint: Some("At least 12 characters."),
            ..Field::new("password", "Password", "password", "new-password")
        },
        Field::new(
            "password_confirm",
            "Confirm password",
            "password",
            "new-password",
        ),
        Field {
            hint: Some(base_hint),
            value: typed(|v| v.base_url.as_deref()),
            ..Field::new("base_url", "Base URL", "url", "url")
        },
    ];
    fields
        .into_iter()
        .map(|f| text_field(&with_error(f, errors)))
        .collect()
}

/// Anonymous access, who creates organizations and the default visibility.
fn choice_fields(errors: &[FieldError], values: Option<&SetupForm>) -> Vec<Markup> {
    let error_for = |name: &str| errors.iter().find(|e| e.field == name).map(|e| e.message);
    vec![
        checkbox_field(&CheckboxField {
            id: "anonymous_access",
            label: "Allow anonymous access",
            name: "anonymous_access",
            checked: values.is_none_or(|v| v.anonymous_access.is_some()),
            hint: Some("Visitors can browse public models without signing in. Untick the box to make everyone sign in first."),
        }),
        select_field(&SelectField {
            id: "org_creation",
            label: "Who may create organizations",
            name: "org_creation",
            options: &[("admins", "Administrators only"), ("members", "Any member")],
            selected: values.and_then(|v| v.org_creation.as_deref()),
            hint: Some("Administrators only is the default."),
            error: error_for("org_creation"),
        }),
        select_field(&SelectField {
            id: "default_visibility",
            label: "Default visibility for new repositories",
            name: "default_visibility",
            options: &VISIBILITY_CHOICES,
            selected: Some(
                values
                    .and_then(|v| v.default_visibility.as_deref())
                    .unwrap_or("private"),
            ),
            hint: Some("Private is the default."),
            error: error_for("default_visibility"),
        }),
    ]
}

/// The field with its error message, if `errors` names it.
fn with_error<'a>(field: Field<'a>, errors: &[FieldError]) -> Field<'a> {
    let error = errors
        .iter()
        .find(|e| e.field == field.name)
        .map(|e| e.message);
    Field { error, ..field }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "http://127.0.0.1:8080";

    #[test]
    fn page_lists_every_wizard_field_and_hidden_values() {
        let html = page("tok-value", "csrf-value", &[], BASE, None);
        for name in [
            "handle",
            "email",
            "password",
            "password_confirm",
            "base_url",
            "anonymous_access",
            "org_creation",
            "default_visibility",
        ] {
            assert!(html.contains(&format!("name=\"{name}\"")), "missing {name}");
        }
        assert!(html.contains("value=\"tok-value\""));
        assert!(html.contains("value=\"csrf-value\""));
        assert!(html.contains("Create the first administrator"));
    }

    #[test]
    fn base_url_hint_names_the_kept_value() {
        let html = page("t", "c", &[], BASE, None);
        assert!(html.contains("Leave blank to keep http://127.0.0.1:8080."));
    }

    #[test]
    fn errors_show_as_a_banner_and_beside_their_field() {
        let errors = [FieldError::new("handle", "Pick another handle.")];
        let html = page("t", "c", &errors, BASE, None);
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains("Pick another handle."));
        assert!(html.contains("aria-invalid=\"true\""));
    }

    #[test]
    fn error_text_is_escaped() {
        let errors = [FieldError::new("email", "<i>bad</i>")];
        let html = page("t", "c", &errors, BASE, None);
        assert!(!html.contains("<i>bad</i>"));
    }

    #[test]
    fn hidden_values_are_escaped() {
        let html = page("\"><script>x</script>", "c", &[], BASE, None);
        assert!(!html.contains("<script>x</script>"));
    }

    fn filled() -> SetupForm {
        SetupForm {
            token: None,
            csrf: None,
            handle: Some("ada".into()),
            email: Some("ada@example.org".into()),
            password: Some("hunter2hunter2".into()),
            password_confirm: Some("hunter2hunter2".into()),
            base_url: Some("https://kipu.example.org".into()),
            anonymous_access: Some("on".into()),
            org_creation: Some("members".into()),
            default_visibility: Some("internal".into()),
        }
    }

    #[test]
    fn page_is_a_post_form_that_a_browser_can_submit() {
        let html = page("t", "c", &[], BASE, None);
        assert!(html.contains("<form method=\"post\" action=\"/setup\">"));
        assert!(html.contains("type=\"submit\""));
        let form_end = html.find("</form>").unwrap();
        for name in [
            "handle",
            "token",
            "csrf",
            "org_creation",
            "default_visibility",
        ] {
            let at = html.find(&format!("name=\"{name}\"")).unwrap();
            assert!(at < form_end, "{name} is outside the form");
        }
    }

    #[test]
    fn defaults_are_admins_private_and_anonymous_on() {
        let html = page("t", "c", &[], BASE, None);
        assert!(html.contains("checked"));
        let first = |name: &str| {
            let select = html.find(&format!("name=\"{name}\"")).unwrap();
            let option = html[select..].find("<option value=\"").unwrap();
            let start = select + option + "<option value=\"".len();
            html[start..].split('"').next().unwrap().to_owned()
        };
        assert_eq!(first("org_creation"), "admins");
        assert!(html.contains("<option value=\"private\" selected>"));
        assert!(!html.contains("gated"));
    }

    #[test]
    fn an_unticked_box_stays_unticked_after_an_error() {
        let form = SetupForm {
            anonymous_access: None,
            ..filled()
        };
        assert!(!page("t", "c", &[], BASE, Some(&form)).contains("checked"));
    }

    #[test]
    fn earlier_answers_come_back_but_passwords_do_not() {
        let html = page("t", "c", &[], BASE, Some(&filled()));
        assert!(html.contains("value=\"ada\""));
        assert!(html.contains("value=\"ada@example.org\""));
        assert!(html.contains("<option value=\"members\" selected>"));
        assert!(html.contains("<option value=\"internal\" selected>"));
        assert!(html.contains("checked"));
        assert!(!html.contains("hunter2"));
    }
}
