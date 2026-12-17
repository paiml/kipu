// SPDX-License-Identifier: Apache-2.0
//! Records of removal: tombstones left by a purge.

use kipu_core::Digest;

/// What is kept about a blob whose bytes were permanently removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    /// The blob that was purged.
    pub blake3: Digest,
    /// Why it was purged, as stated by the administrator.
    pub reason: String,
    /// When, RFC 3339 UTC.
    pub at: String,
    /// Whether a later upload of the same bytes is refused.
    pub refuse_reupload: bool,
}
