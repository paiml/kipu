// SPDX-License-Identifier: Apache-2.0
//! HTTP service layer for Kipu: configuration, first-run setup, problem responses and routes.
//!
//! [`serve`] runs the whole server. [`router`] builds the routes for tests and embedding.

pub mod admin;
mod admin_access;
mod admin_data_pages;
mod admin_roles;
mod admin_settings;
mod admin_storage;
pub mod auth;
pub mod blob_locks;
pub mod blob_stores;
pub mod config;
pub mod csrf;
pub mod database_settings;
pub mod error;
pub mod gate;
pub mod http;
pub mod login;
pub mod oidc_settings;
pub mod operator;
pub mod password;
pub mod policy_settings;
pub mod problem;
pub mod routes;
pub mod s3_settings;
pub mod security;
pub mod server;
pub mod session;
pub mod settings;
pub mod setup;
pub mod state;
pub mod throttle;
pub mod tokens;
pub mod validate;
pub mod wizard;

mod access_api;
mod access_pages;
mod api_csrf;
mod api_json;
mod apr_files;
mod audience;
mod browse;
mod card_data;
mod card_draft;
mod card_edit_pages;
mod card_pages;
mod card_preview;
mod catalog;
mod chrome;
mod commit;
mod commit_changes;
mod compat;
mod compat_files;
mod compat_info;
mod compat_items;
mod compat_list;
mod compat_tree;
mod compat_whoami;
mod explore;
mod fsck;
mod gc;
mod history;
mod identity_pages;
mod instance_access;
mod job_pages;
mod jobs_api;
mod key_pages;
mod keys_api;
mod lifecycle;
mod maintenance;
mod metrics;
mod model_index;
mod model_pages;
mod models;
mod moves;
mod new_model_pages;
mod oidc_accounts;
mod oidc_checks;
mod oidc_flow;
mod oidc_grant;
mod oidc_jwt;
mod oidc_pages;
mod oidc_person;
mod oidc_provider;
mod org_fields;
mod org_invites;
mod org_member_pages;
mod org_page_parts;
mod org_pages;
mod org_settings_pages;
mod orgs;
mod personal_data;
mod privacy_pages;
mod protocol;
mod purge;
mod refs;
mod repo_auth;
mod settings_pages;
mod signature_api;
mod signatures;
mod staging;
mod stored_bytes;
mod team_pages;
mod teams;
mod transfer;
mod transfer_complete;
mod upload_pages;
mod view_only;

#[cfg(test)]
mod access_tests;
#[cfg(test)]
mod admin_data_tests;
#[cfg(test)]
mod admin_tests;
#[cfg(test)]
mod apr_files_tests;
#[cfg(test)]
mod auth_tests;
#[cfg(test)]
mod browser_tests;
#[cfg(test)]
mod card_edit_tests;
#[cfg(test)]
mod card_preview_tests;
#[cfg(test)]
mod card_tests;
#[cfg(test)]
mod compat_attack_tests;
#[cfg(test)]
mod compat_files_tests;
#[cfg(test)]
mod compat_info_tests;
#[cfg(test)]
mod compat_list_tests;
#[cfg(test)]
mod compat_test_client;
#[cfg(test)]
mod compat_tree_tests;
#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod fsck_tests;
#[cfg(test)]
mod gc_fault_tests;
#[cfg(test)]
mod gc_tests;
#[cfg(test)]
mod instance_access_tests;
#[cfg(test)]
mod job_pages_tests;
#[cfg(test)]
mod jobs_tests;
#[cfg(test)]
mod key_pages_tests;
#[cfg(test)]
mod keys_api_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod metrics_attack_tests;
#[cfg(test)]
mod metrics_tests;
#[cfg(test)]
mod model_index_tests;
#[cfg(test)]
mod model_search_tests;
#[cfg(test)]
mod moves_tests;
#[cfg(test)]
mod oidc_accounts_tests;

#[cfg(test)]
mod oidc_attack_tests;
#[cfg(test)]
mod oidc_checks_tests;
#[cfg(test)]
mod oidc_flow_tests;
#[cfg(test)]
mod oidc_jwt_tests;
#[cfg(test)]
mod oidc_mock;
#[cfg(test)]
mod oidc_pages_tests;
#[cfg(test)]
mod oidc_provider_tests;
#[cfg(test)]
mod operator_tests;
#[cfg(test)]
mod org_matrix_tests;
#[cfg(test)]
mod org_pages_tests;
#[cfg(test)]
mod orgs_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod postgres_tests;
#[cfg(test)]
mod privacy_attack_tests;
#[cfg(test)]
mod privacy_tests;
#[cfg(test)]
mod purge_tests;
#[cfg(test)]
mod refs_tests;
#[cfg(test)]
mod restore_tests;
#[cfg(test)]
mod search_privacy_tests;
#[cfg(test)]
mod settings_pages_tests;
#[cfg(test)]
mod settings_tests;
#[cfg(test)]
mod signatures_tests;
#[cfg(test)]
mod storage_tests;
#[cfg(test)]
mod teams_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod transfer_tests;
#[cfg(test)]
mod trust_attack_tests;
#[cfg(test)]
mod view_only_tests;
#[cfg(test)]
mod web_commit_tests;

pub use config::Config;
pub use error::ServeError;
pub use routes::router;
pub use server::{serve, serve_on};
pub use state::AppState;
