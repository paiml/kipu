// SPDX-License-Identifier: Apache-2.0
//! Tests for the signing keys page: the account and organization scopes, who may change keys,
//! refused forms that keep what was typed, escaping of hostile names and key text, and labels.

use super::*;
use crate::models::models_tests::{viewer, ESCAPED, PAYLOAD};
use crate::orgs::OrgHeader;

/// An active key with a plain name.
const ACTIVE: KeyRow<'static> = KeyRow {
    id: "key-1",
    name: "laptop",
    fingerprint: "SHA256:abc123",
    created: "2026-03-01T10:00:00Z",
    revoked: None,
};

/// A key revoked after it was added.
const REVOKED: KeyRow<'static> = KeyRow {
    id: "key-2",
    name: "old",
    fingerprint: "SHA256:def456",
    created: "2026-01-01T10:00:00Z",
    revoked: Some("2026-02-01T10:00:00Z"),
};

/// A form with nothing typed and no error.
const EMPTY_FORM: KeyForm<'static> = KeyForm {
    name: "",
    public_key: "",
    name_error: None,
    key_error: None,
};

/// A view with the given keys and rights, and no messages.
fn view<'a>(keys: &'a [KeyRow<'a>], can_change: bool) -> KeysView<'a> {
    KeysView {
        csrf: "csrf-abc",
        keys,
        can_change,
        form: EMPTY_FORM,
        notice: None,
        form_error: None,
    }
}

/// An organization header for the organization scope.
fn org() -> OrgHeader<'static> {
    OrgHeader {
        handle: "acme",
        display_name: None,
        is_owner: true,
    }
}

/// Renders the account page for the given view.
fn account(view: &KeysView<'_>) -> String {
    keys_page(&viewer(), KeyScope::Account, view).into_string()
}

#[test]
fn account_page_posts_to_the_account_address_with_csrf() {
    let keys = [ACTIVE];
    let out = account(&view(&keys, true));
    assert!(out.contains("<title>Signing keys"), "{out}");
    assert!(out.contains("action=\"/settings/keys\""), "{out}");
    assert!(out.contains("name=\"csrf\" value=\"csrf-abc\""), "{out}");
}

#[test]
fn revoke_button_posts_to_the_key_revoke_address() {
    let keys = [ACTIVE];
    let out = account(&view(&keys, true));
    assert!(
        out.contains("action=\"/settings/keys/key-1/revoke\""),
        "{out}"
    );
    assert!(out.contains("Revoke</button>"), "{out}");
}

#[test]
fn revoked_key_shows_its_state_and_no_revoke_button() {
    let keys = [REVOKED];
    let out = account(&view(&keys, true));
    assert!(out.contains("Revoked"), "{out}");
    assert!(!out.contains("/revoke"), "{out}");
}

#[test]
fn readers_see_keys_but_no_add_form_or_revoke_buttons() {
    let keys = [ACTIVE];
    let out = account(&view(&keys, false));
    assert!(out.contains("laptop"), "{out}");
    assert!(!out.contains("name=\"public_key\""), "{out}");
    assert!(!out.contains("/revoke"), "{out}");
}

#[test]
fn empty_list_says_so() {
    let out = account(&view(&[], true));
    assert!(out.contains("No keys yet"), "{out}");
}

#[test]
fn form_fields_have_labels_linked_to_their_inputs() {
    let out = account(&view(&[], true));
    assert!(out.contains("<label for=\"name\">Name</label>"), "{out}");
    assert!(
        out.contains("<label for=\"public_key\">Public key</label>"),
        "{out}"
    );
    assert!(
        out.contains("id=\"public_key\" name=\"public_key\""),
        "{out}"
    );
}

#[test]
fn refused_form_keeps_what_was_typed_and_shows_the_messages() {
    let keys: [KeyRow<'static>; 0] = [];
    let typed = KeysView {
        form: KeyForm {
            name: "my key",
            public_key: "not a key",
            name_error: Some("Use 1 to 100 characters."),
            key_error: Some("This is not an Ed25519 public key."),
        },
        form_error: Some("The key was not added."),
        ..view(&keys, true)
    };
    let out = account(&typed);
    assert!(out.contains("value=\"my key\""), "{out}");
    assert!(out.contains(">not a key</textarea>"), "{out}");
    assert!(out.contains("Use 1 to 100 characters."), "{out}");
    assert!(out.contains("This is not an Ed25519 public key."), "{out}");
    assert!(out.contains("The key was not added."), "{out}");
    assert!(out.contains("aria-invalid=\"true\""), "{out}");
}

#[test]
fn hostile_name_and_typed_key_text_are_escaped() {
    let hostile = KeyRow {
        name: PAYLOAD,
        ..ACTIVE
    };
    let keys = [hostile];
    let typed = KeysView {
        form: KeyForm {
            name: PAYLOAD,
            public_key: "</textarea><script>alert(1)</script>",
            name_error: None,
            key_error: None,
        },
        ..view(&keys, true)
    };
    let out = account(&typed);
    assert!(!out.contains(PAYLOAD), "raw payload: {out}");
    assert!(out.contains(ESCAPED), "{out}");
    assert!(!out.contains("<script>alert(1)"), "{out}");
    assert!(out.contains("&lt;/textarea&gt;&lt;script&gt;"), "{out}");
}

#[test]
fn organization_scope_sits_under_the_tabs_and_posts_to_its_keys() {
    let keys = [ACTIVE];
    let org = org();
    let out = keys_page(&viewer(), KeyScope::Organization(&org), &view(&keys, true)).into_string();
    assert!(out.contains("action=\"/orgs/acme/keys\""), "{out}");
    assert!(
        out.contains("action=\"/orgs/acme/keys/key-1/revoke\""),
        "{out}"
    );
    assert!(out.contains("aria-label=\"Organization\""), "{out}");
    assert!(out.contains("Signing keys · acme"), "{out}");
}

#[test]
fn how_to_make_a_key_names_the_command_line_steps() {
    let out = account(&view(&[], false));
    assert!(out.contains("kipu key generate signing.pem"), "{out}");
    assert!(
        out.contains("kipu key add signing.pem --name laptop"),
        "{out}"
    );
}

#[test]
fn notice_shows_as_a_success_banner() {
    let keys = [ACTIVE];
    let typed = KeysView {
        notice: Some("Key added."),
        ..view(&keys, true)
    };
    let out = account(&typed);
    assert!(out.contains("Key added."), "{out}");
}
