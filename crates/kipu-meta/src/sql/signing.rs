// SPDX-License-Identifier: Apache-2.0
//! Statements for signing keys and signatures.

use async_trait::async_trait;
use kipu_core::signing::{PublicKey, ALGORITHM};
use kipu_core::{Digest, EntityId, IdKind};
use sqlx::{QueryBuilder, Row};

use super::store::{classify, stored, stored_id};
use super::{begin_write, write_one, Conn, Db, DbRow, Store};
use crate::signing::{KeyOwner, NewSignature, SigningKey, SigningStore, StoredSignature};
use crate::{MetaError, Result};

const INSERT_KEY: &str = "INSERT INTO signing_keys \
     (id, owner_kind, owner_id, name, alg, public_key, fingerprint, created_at) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";
const LIST_KEYS: &str =
    "SELECT id, owner_kind, owner_id, name, public_key, created_at, revoked_at \
     FROM signing_keys WHERE owner_kind = $1 AND owner_id = $2 ORDER BY created_at DESC, id DESC";
const GET_KEY: &str = "SELECT id, owner_kind, owner_id, name, public_key, created_at, revoked_at \
     FROM signing_keys WHERE id = $1";
const REVOKE_KEY: &str = "UPDATE signing_keys SET revoked_at = $1 \
     WHERE id = $2 AND owner_kind = $3 AND owner_id = $4 AND revoked_at IS NULL";
const PUT_SIGNATURE: &str = "INSERT INTO signatures (repo_id, revision_id, key_id, alg, sig) \
     VALUES ($1, $2, $3, $4, $5) \
     ON CONFLICT (repo_id, revision_id, key_id) DO UPDATE SET sig = excluded.sig";
const REVISION_KNOWN: &str = "SELECT COUNT(*) FROM revisions WHERE repo_id = $1 AND id = $2";
// Followed by the list of revisions.
const LIST_SIGNATURES: &str =
    "SELECT s.revision_id, s.key_id, s.sig, k.id, k.owner_kind, k.owner_id, k.name, \
     k.public_key, k.created_at, k.revoked_at FROM signatures s \
     LEFT JOIN signing_keys k ON k.id = s.key_id \
     WHERE s.repo_id = ";

/// A key from the columns that every key statement selects.
fn key_from_row(row: &DbRow) -> Result<SigningKey> {
    let id: String = row.try_get("id")?;
    let owner_kind: String = row.try_get("owner_kind")?;
    let owner_id: String = row.try_get("owner_id")?;
    let public_key: String = row.try_get("public_key")?;
    let public_key = PublicKey::parse(&public_key)
        .map_err(|_| MetaError::Invalid(format!("stored key is malformed: {id}")))?;
    let owner = if owner_kind == "org" {
        KeyOwner::Org(stored_id(IdKind::Org, &owner_id)?)
    } else {
        KeyOwner::Account(stored_id(IdKind::Account, &owner_id)?)
    };
    Ok(SigningKey {
        id: stored(&id, "key id")?,
        owner,
        name: row.try_get("name")?,
        fingerprint: public_key.fingerprint(),
        public_key,
        created_at: row.try_get("created_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

fn signature_from_row(row: &DbRow) -> Result<StoredSignature> {
    let revision: String = row.try_get("revision_id")?;
    let key_id: String = row.try_get("key_id")?;
    let known: Option<String> = row.try_get("id")?;
    Ok(StoredSignature {
        revision: stored(&revision, "revision id")?,
        key_id: stored(&key_id, "key id")?,
        sig: row.try_get("sig")?,
        key: known.map(|_| key_from_row(row)).transpose()?,
    })
}

/// Store signatures inside a transaction that knows the revision exists.
pub(crate) async fn put_signatures(
    conn: &mut Conn,
    repo_id: EntityId,
    revision: Digest,
    signatures: &[NewSignature],
) -> Result<()> {
    for signature in signatures {
        sqlx::query(PUT_SIGNATURE)
            .bind(repo_id.to_string())
            .bind(revision.to_string())
            .bind(signature.key_id.to_string())
            .bind(ALGORITHM)
            .bind(&signature.sig)
            .execute(&mut *conn)
            .await
            .map_err(classify)?;
    }
    Ok(())
}

#[async_trait]
impl SigningStore for Store {
    async fn add_signing_key(
        &self,
        owner: KeyOwner,
        name: &str,
        key: PublicKey,
        at: &str,
    ) -> Result<SigningKey> {
        let added = SigningKey {
            id: EntityId::generate(IdKind::Key),
            owner,
            name: name.to_owned(),
            fingerprint: key.fingerprint(),
            public_key: key,
            created_at: at.to_owned(),
            revoked_at: None,
        };
        let insert = sqlx::query(INSERT_KEY)
            .bind(added.id.to_string())
            .bind(owner.kind())
            .bind(owner.id().to_string())
            .bind(name)
            .bind(ALGORITHM)
            .bind(key.to_base64())
            .bind(added.fingerprint.clone())
            .bind(at);
        write_one(&self.pool, insert).await.map_err(classify)?;
        Ok(added)
    }

    async fn list_signing_keys(&self, owner: KeyOwner) -> Result<Vec<SigningKey>> {
        let rows = sqlx::query(LIST_KEYS)
            .bind(owner.kind())
            .bind(owner.id().to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(key_from_row).collect()
    }

    async fn get_signing_key(&self, id: EntityId) -> Result<Option<SigningKey>> {
        let row = sqlx::query(GET_KEY)
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(key_from_row).transpose()
    }

    async fn revoke_signing_key(&self, owner: KeyOwner, id: EntityId, at: &str) -> Result<bool> {
        let revoke = sqlx::query(REVOKE_KEY)
            .bind(at)
            .bind(id.to_string())
            .bind(owner.kind())
            .bind(owner.id().to_string());
        Ok(write_one(&self.pool, revoke).await? == 1)
    }

    async fn add_signatures(
        &self,
        repo_id: EntityId,
        revision: Digest,
        signatures: &[NewSignature],
    ) -> Result<()> {
        let mut tx = begin_write(&self.pool).await?;
        let known: i64 = sqlx::query_scalar(REVISION_KNOWN)
            .bind(repo_id.to_string())
            .bind(revision.to_string())
            .fetch_one(&mut *tx)
            .await?;
        if known == 0 {
            return Err(MetaError::NotFound);
        }
        put_signatures(&mut tx, repo_id, revision, signatures).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn list_signatures(
        &self,
        repo_id: EntityId,
        revisions: &[Digest],
    ) -> Result<Vec<StoredSignature>> {
        if revisions.is_empty() {
            return Ok(Vec::new());
        }
        let mut query = QueryBuilder::<Db>::new(LIST_SIGNATURES);
        query.push_bind(repo_id.to_string());
        query.push(" AND s.revision_id IN (");
        let mut list = query.separated(", ");
        for revision in revisions {
            list.push_bind(revision.to_string());
        }
        query.push(") ORDER BY s.revision_id, s.key_id");
        let rows = query.build().fetch_all(&self.pool).await?;
        rows.iter().map(signature_from_row).collect()
    }
}
