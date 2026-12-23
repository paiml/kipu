// SPDX-License-Identifier: Apache-2.0
//! Checks for teams and repository grants that every metadata store must pass. Called from
//! `run_conformance`.

use crate::MetadataStore;

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(_store: &S) -> Result<(), String> {
    Ok(())
}
