// SPDX-License-Identifier: Apache-2.0
//! What a signature of a revision is worth. This is the only place that decides it.
//!
//! A key counts for a revision when its owner is the author of the revision, or the organization
//! whose handle is the namespace of the repository. A key that counts and matches the revision is
//! verified unless it was revoked. Any other key is unknown, and its name and fingerprint are not
//! shown to anybody. The state is worked out each time a revision is read, never stored.

use std::collections::{HashMap, HashSet};

use kipu_core::manifest::Signature;
use kipu_core::signing::{is_signature_shaped, SignatureState, ALGORITHM};
use kipu_core::wire_keys::{KeyInfo, SignatureInfo};
use kipu_core::{Digest, EntityId};
use kipu_meta::{KeyOwner, MetaError, NewSignature, Org, Repo, SigningKey};

use crate::commit::Reject;
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::state::AppState;

/// Most signatures that one revision takes.
pub(crate) const MAX_SIGNATURES: usize = 8;
/// Most signatures that are kept for one revision, over all requests.
const MAX_STORED: usize = 64;
/// The refusal of a commit or tag that the organization's policy does not allow.
pub(crate) const SIGNATURE_REQUIRED_DETAIL: &str =
    "This organization takes only signed revisions on the default branch. Push with kipu push --sign-key.";

/// Signatures to store with a revision, and the keys among theirs that count for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    /// The signatures, in the order they were given.
    pub signatures: Vec<NewSignature>,
    /// The fingerprints of the keys that count for the revision. All of them signed it.
    pub fingerprints: Vec<String>,
}

impl Checked {
    /// Whether a key that counts for the revision signed it.
    pub(crate) fn verified(&self) -> bool {
        !self.fingerprints.is_empty()
    }
}

/// Check signatures sent with a new revision, or added to a stored one, by `author` of `repo`.
/// A signature by a key that is not registered, or that belongs to someone else, is accepted and
/// stored. A signature by a key that counts is refused when it does not match or the key is
/// revoked.
pub(crate) async fn check_new(
    state: &AppState,
    repo: &Repo,
    author: EntityId,
    revision: Digest,
    given: &[Signature],
) -> Result<Checked, Reject> {
    check_shape(given)?;
    let org = owning_org(state, repo)
        .await
        .map_err(|err| store_reject(&err))?;
    check_room(state, repo, revision, given).await?;
    let mut checked = Checked {
        signatures: Vec::with_capacity(given.len()),
        fingerprints: Vec::new(),
    };
    for signature in given {
        let key = state
            .meta
            .get_signing_key(signature.key_id)
            .await
            .map_err(|err| store_reject(&err))?;
        let (worth, shown) = judge(
            key.as_ref(),
            author,
            org.as_ref(),
            &revision,
            &signature.sig,
        );
        if let Some(detail) = refusal_of(worth) {
            return Err(Reject::new(ProblemKind::InvalidRequest, detail));
        }
        checked
            .fingerprints
            .extend(shown.map(|key| key.fingerprint.clone()));
        checked.signatures.push(NewSignature {
            key_id: signature.key_id,
            sig: signature.sig.clone(),
        });
    }
    Ok(checked)
}

/// Why a new signature with this worth is refused. `None` when it is stored.
fn refusal_of(worth: SignatureState) -> Option<&'static str> {
    match worth {
        SignatureState::Verified | SignatureState::UnknownKey => None,
        SignatureState::Invalid => {
            Some("A signature by a key of this author or organization does not match the revision.")
        }
        SignatureState::RevokedKey => Some("A signature by a revoked key is not accepted."),
    }
}

/// Refuse signatures that would leave the revision with more than [`MAX_STORED`]. Anyone who may
/// push can add signatures by keys that are not registered, so their number needs a limit.
async fn check_room(
    state: &AppState,
    repo: &Repo,
    revision: Digest,
    given: &[Signature],
) -> Result<(), Reject> {
    if given.is_empty() {
        return Ok(());
    }
    let stored = state
        .meta
        .list_signatures(repo.id, &[revision])
        .await
        .map_err(|err| store_reject(&err))?;
    let kept = stored
        .iter()
        .filter(|old| given.iter().all(|new| new.key_id != old.key_id))
        .count();
    if kept + given.len() > MAX_STORED {
        return Err(Reject::new(
            ProblemKind::InvalidRequest,
            format!("A revision keeps at most {MAX_STORED} signatures."),
        ));
    }
    Ok(())
}

/// The count, the algorithm, the shape of each text and the uniqueness of the keys.
fn check_shape(given: &[Signature]) -> Result<(), Reject> {
    if given.len() > MAX_SIGNATURES {
        return Err(Reject::new(
            ProblemKind::InvalidRequest,
            format!("A revision takes at most {MAX_SIGNATURES} signatures."),
        ));
    }
    let mut seen = HashSet::new();
    let fault = given
        .iter()
        .find_map(|signature| shape_fault(signature, seen.insert(signature.key_id)));
    fault.map_or(Ok(()), |detail| {
        Err(Reject::new(ProblemKind::InvalidRequest, detail))
    })
}

/// What is wrong with the form of one signature. `first` says that its key was not used before it.
fn shape_fault(signature: &Signature, first: bool) -> Option<&'static str> {
    if signature.alg != ALGORITHM {
        Some("The signature algorithm must be ed25519.")
    } else if !is_signature_shaped(&signature.sig) {
        Some("A signature must be base64 of 64 bytes.")
    } else if !first {
        Some("Each key may sign a revision only once.")
    } else {
        None
    }
}

/// Refuse a move of `ref_name` in `repo` that the organization's signature policy does not allow.
/// The policy covers the default branch and every tag. `verified` says whether the revision that
/// the reference will point at has a verified signature.
pub(crate) async fn require_for_ref(
    state: &AppState,
    repo: &Repo,
    ref_name: &str,
    verified: bool,
) -> Result<(), Reject> {
    let policed = ref_name.starts_with("refs/tags/")
        || ref_name == format!("refs/heads/{}", repo.default_branch);
    if verified || !policed {
        return Ok(());
    }
    let org = owning_org(state, repo)
        .await
        .map_err(|err| store_reject(&err))?;
    match org {
        Some(org) if org.profile.require_signatures => Err(Reject::new(
            ProblemKind::SignatureRequired,
            SIGNATURE_REQUIRED_DETAIL,
        )),
        _ => Ok(()),
    }
}

/// The signatures of each revision of `repo`, each with its state. `revisions` pairs every
/// revision with its author. A revision with no signatures has no entry.
pub(crate) async fn read(
    state: &AppState,
    repo: &Repo,
    revisions: &[(Digest, EntityId)],
) -> Result<HashMap<Digest, Vec<SignatureInfo>>, MetaError> {
    let ids: Vec<Digest> = revisions.iter().map(|(digest, _)| *digest).collect();
    let authors: HashMap<Digest, EntityId> = revisions.iter().copied().collect();
    let org = owning_org(state, repo).await?;
    let stored = state.meta.list_signatures(repo.id, &ids).await?;
    let mut found: HashMap<Digest, Vec<SignatureInfo>> = HashMap::new();
    for signature in stored {
        let Some(&author) = authors.get(&signature.revision) else {
            continue;
        };
        let (judged, shown) = judge(
            signature.key.as_ref(),
            author,
            org.as_ref(),
            &signature.revision,
            &signature.sig,
        );
        found
            .entry(signature.revision)
            .or_default()
            .push(SignatureInfo {
                key_id: signature.key_id.to_string(),
                alg: ALGORITHM.to_owned(),
                sig: signature.sig,
                state: judged.as_str().to_owned(),
                key_name: shown.map(|key| key.name.clone()),
                fingerprint: shown.map(|key| key.fingerprint.clone()),
            });
    }
    Ok(found)
}

/// The state of one signature, and the key to show with it. The key is shown only when it counts.
fn judge<'a>(
    key: Option<&'a SigningKey>,
    author: EntityId,
    org: Option<&Org>,
    revision: &Digest,
    sig: &str,
) -> (SignatureState, Option<&'a SigningKey>) {
    let Some(key) = key.filter(|key| counts(key, author, org)) else {
        return (SignatureState::UnknownKey, None);
    };
    let state = if !key.public_key.signed(revision, sig) {
        SignatureState::Invalid
    } else if key.revoked_at.is_some() {
        SignatureState::RevokedKey
    } else {
        SignatureState::Verified
    };
    (state, Some(key))
}

/// The state that a revision shows: the first of verified, invalid, revoked and unknown that any
/// of its signatures has. `None` when it has no signature.
pub(crate) fn summary(signatures: &[SignatureInfo]) -> Option<SignatureState> {
    const ORDER: [SignatureState; 4] = [
        SignatureState::Verified,
        SignatureState::Invalid,
        SignatureState::RevokedKey,
        SignatureState::UnknownKey,
    ];
    ORDER.into_iter().find(|state| {
        signatures
            .iter()
            .any(|signature| signature.state == state.as_str())
    })
}

/// Whether the stored signatures of `revision` make it verified now.
pub(crate) async fn is_verified(
    state: &AppState,
    repo: &Repo,
    revision: Digest,
    author: EntityId,
) -> Result<bool, MetaError> {
    let mut found = read(state, repo, &[(revision, author)]).await?;
    let list = found.remove(&revision).unwrap_or_default();
    Ok(summary(&list) == Some(SignatureState::Verified))
}

/// The organization whose handle is the namespace of `repo`, if there is one.
pub(crate) async fn owning_org(state: &AppState, repo: &Repo) -> Result<Option<Org>, MetaError> {
    state.meta.get_org(&repo.namespace).await
}

/// The wire form of a registered key.
pub(crate) fn key_info(key: &SigningKey) -> KeyInfo {
    KeyInfo {
        id: key.id.to_string(),
        name: key.name.clone(),
        alg: ALGORITHM.to_owned(),
        public_key: key.public_key.to_base64(),
        fingerprint: key.fingerprint.clone(),
        created_at: key.created_at.clone(),
        revoked_at: key.revoked_at.clone(),
    }
}

/// Whether `key` counts for a revision by `author` in a repository of `org`.
fn counts(key: &SigningKey, author: EntityId, org: Option<&Org>) -> bool {
    match key.owner {
        KeyOwner::Account(id) => id == author,
        KeyOwner::Org(id) => org.is_some_and(|org| org.id == id),
    }
}

/// Log a store failure and give the fixed refusal for it.
pub(crate) fn store_reject(err: &MetaError) -> Reject {
    tracing::error!(error = %err, "checking signatures failed");
    let refusal = Refusal::internal();
    Reject::new(refusal.kind, refusal.detail)
}
