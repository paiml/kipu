// SPDX-License-Identifier: Apache-2.0
//! The tables that a backup holds, with their columns, and the tables it leaves out.
//!
//! Both lists are the only description of the backup format. A test compares them with the
//! schema of a migrated database, so a table or column added by a later migration cannot be
//! forgotten silently.

/// How a column is written in a backup line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColumnType {
    /// Text, written as a JSON string.
    Text,
    /// An integer or a flag, written as a JSON number.
    Integer,
    /// Raw bytes, written as standard base64.
    Bytes,
}

/// One column of a backed-up table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Column {
    /// Name of the column in both dialects.
    pub(crate) name: &'static str,
    /// How its values are written.
    pub(crate) kind: ColumnType,
}

/// One table of the backup, in the order that rows can be inserted: a parent before its children.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Table {
    /// Name of the table in both dialects.
    pub(crate) name: &'static str,
    /// Every column, in the order of the schema.
    pub(crate) columns: &'static [Column],
    /// The primary key, which orders the rows of a backup.
    pub(crate) key: &'static [&'static str],
}

const fn text(name: &'static str) -> Column {
    Column {
        name,
        kind: ColumnType::Text,
    }
}

const fn integer(name: &'static str) -> Column {
    Column {
        name,
        kind: ColumnType::Integer,
    }
}

const fn bytes(name: &'static str) -> Column {
    Column {
        name,
        kind: ColumnType::Bytes,
    }
}

/// Every table that a backup holds. Rows of each table are written in the order of its key.
pub(crate) const TABLES: &[Table] = &[
    Table {
        name: "settings",
        columns: &[text("key"), text("value")],
        key: &["key"],
    },
    Table {
        name: "namespaces",
        columns: &[text("handle"), text("kind"), text("owner_id")],
        key: &["handle"],
    },
    Table {
        name: "accounts",
        columns: &[
            text("id"),
            text("handle"),
            text("display_name"),
            text("email"),
            text("password_hash"),
            text("totp_secret"),
            text("state"),
            text("created_at"),
            integer("instance_admin"),
            text("suspended_by"),
        ],
        key: &["id"],
    },
    Table {
        name: "orgs",
        columns: &[
            text("id"),
            text("namespace"),
            text("display_name"),
            text("display_name_visibility"),
            text("description"),
            text("description_visibility"),
            text("website"),
            text("website_visibility"),
            text("default_storage"),
            integer("allow_member_repo_create"),
            text("created_at"),
            text("members_visibility"),
            integer("require_signatures"),
        ],
        key: &["id"],
    },
    Table {
        name: "memberships",
        columns: &[
            text("org_id"),
            text("account_id"),
            text("role"),
            integer("managed"),
        ],
        key: &["org_id", "account_id"],
    },
    Table {
        name: "identities",
        columns: &[
            text("issuer"),
            text("subject"),
            text("account_id"),
            text("label"),
            text("linked_at"),
            text("last_used_at"),
            text("confirmed_at"),
        ],
        key: &["issuer", "subject"],
    },
    Table {
        name: "teams",
        columns: &[text("id"), text("org_id"), text("name")],
        key: &["id"],
    },
    Table {
        name: "team_members",
        columns: &[text("team_id"), text("account_id"), integer("managed")],
        key: &["team_id", "account_id"],
    },
    Table {
        name: "repos",
        columns: &[
            text("id"),
            text("namespace"),
            text("name"),
            text("visibility"),
            text("storage_backend"),
            text("default_branch"),
            text("state"),
            text("deleted_at"),
        ],
        key: &["id"],
    },
    Table {
        name: "repo_grants",
        columns: &[
            text("repo_id"),
            text("subject_kind"),
            text("subject_id"),
            text("role"),
        ],
        key: &["repo_id", "subject_kind", "subject_id"],
    },
    Table {
        name: "redirects",
        columns: &[
            text("old_namespace"),
            text("old_name"),
            text("repo_id"),
            text("created_at"),
        ],
        key: &["old_namespace", "old_name"],
    },
    Table {
        name: "blobs",
        columns: &[
            text("blake3"),
            text("sha256"),
            integer("size"),
            text("backend"),
            text("state"),
            text("purged_at"),
            text("purge_reason"),
        ],
        key: &["blake3"],
    },
    Table {
        name: "revisions",
        columns: &[
            text("repo_id"),
            text("id"),
            bytes("manifest_bytes"),
            text("author_id"),
            text("created_at"),
        ],
        key: &["repo_id", "id"],
    },
    Table {
        name: "revision_entries",
        columns: &[
            text("repo_id"),
            text("revision_id"),
            text("path"),
            text("blake3"),
            integer("size"),
            text("mode"),
        ],
        key: &["repo_id", "revision_id", "path"],
    },
    Table {
        name: "refs",
        columns: &[
            text("repo_id"),
            text("name"),
            text("revision_id"),
            text("updated_at"),
            text("updated_by"),
        ],
        key: &["repo_id", "name"],
    },
    Table {
        name: "signing_keys",
        columns: &[
            text("id"),
            text("owner_kind"),
            text("owner_id"),
            text("name"),
            text("alg"),
            text("public_key"),
            text("fingerprint"),
            text("created_at"),
            text("revoked_at"),
        ],
        key: &["id"],
    },
    Table {
        name: "signatures",
        columns: &[
            text("repo_id"),
            text("revision_id"),
            text("key_id"),
            text("alg"),
            text("sig"),
        ],
        key: &["repo_id", "revision_id", "key_id"],
    },
    Table {
        name: "tokens",
        columns: &[
            text("id"),
            text("owner_id"),
            text("name"),
            text("token_hash"),
            text("scopes"),
            text("namespaces"),
            text("expires_at"),
            text("last_used_at"),
            text("created_at"),
        ],
        key: &["id"],
    },
    Table {
        name: "audit_events",
        columns: &[
            integer("id"),
            text("at"),
            text("actor"),
            text("action"),
            text("target"),
            text("detail"),
            text("ip"),
        ],
        key: &["id"],
    },
    Table {
        name: "tombstones",
        columns: &[
            text("blake3"),
            text("reason"),
            text("at"),
            integer("refuse_reupload"),
        ],
        key: &["blake3"],
    },
    Table {
        name: "org_invitations",
        columns: &[
            text("org_id"),
            text("account_id"),
            text("role"),
            text("invited_by"),
            text("created_at"),
        ],
        key: &["org_id", "account_id"],
    },
    Table {
        name: "blob_locations",
        columns: &[text("blake3"), text("backend")],
        key: &["blake3", "backend"],
    },
    Table {
        name: "revision_parents",
        columns: &[text("repo_id"), text("revision_id"), text("parent_id")],
        key: &["repo_id", "revision_id", "parent_id"],
    },
];

#[cfg(test)]
/// Tables that a backup leaves out, each with the reason. The reasons are shown to nobody; they
/// document why the list is what it is.
pub(crate) const LEFT_OUT: &[(&str, &str)] = &[
    (
        "refresh_grants",
        "refresh tokens of a sign-in service are secrets, and a new sign-in brings one",
    ),
    (
        "sessions",
        "web sign-ins belong to the server that issued them",
    ),
    (
        "upload_sessions",
        "uploads in progress are not part of the data",
    ),
    (
        "jobs",
        "runs of maintenance jobs describe this server's history",
    ),
    (
        "gc_revision_marks",
        "the next garbage collection marks them again",
    ),
    (
        "gc_blob_marks",
        "the next garbage collection marks them again",
    ),
    (
        "repo_search",
        "rebuilt from the head revision of each repository",
    ),
    (
        "repo_facets",
        "rebuilt from the head revision of each repository",
    ),
    (
        "repo_search_words",
        "the search index of repo_search, rebuilt with it",
    ),
];

/// Looks up a table of the backup by name.
pub(crate) fn find(name: &str) -> Option<&'static Table> {
    TABLES.iter().find(|table| table.name == name)
}
