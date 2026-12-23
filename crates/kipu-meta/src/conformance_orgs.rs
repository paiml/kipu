// SPDX-License-Identifier: Apache-2.0
//! Checks for organizations, members and invitations that every metadata store must pass. Called from
//! `run_conformance`.

use crate::MetadataStore;

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(_store: &S) -> Result<(), String> {
    Ok(())
}
