// SPDX-License-Identifier: Apache-2.0
//! Server-rendered pages, the stylesheet and the static assets of the Kipu web interface.

pub mod account;
pub mod admin;
pub mod admin_storage;
pub mod assets;
pub mod card_editor;
pub mod card_page;
pub mod catalog;
pub mod components;
pub mod dates;
pub mod design;
pub mod icons;
pub mod identity;
pub mod jobs;
pub mod keys;
pub mod layout;
pub mod markdown;
pub mod model_access;
mod model_chrome;
pub mod model_settings;
pub mod models;
pub mod notices;
pub mod org_settings;
pub mod orgs;
pub mod pages;
pub mod privacy;
pub mod teams;
pub mod trust;
pub mod upload_page;

pub use maud::Markup;

#[cfg(test)]
mod contrast;
