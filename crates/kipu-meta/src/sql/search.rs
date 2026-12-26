// SPDX-License-Identifier: Apache-2.0
//! Statements for the search index and the list of models.
//!
//! One condition, [`scope_sql`], selects the repositories that a list may show. The page, the
//! total and the counts all bind the same values in the same order, so they always agree.

use async_trait::async_trait;
use kipu_core::{Digest, EntityId};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Row};

use super::store::{encode_list, repo_from_row, stored};
use super::{
    begin_write, json_rows, text_contains, word_query, words_match, Db, DbArguments, DbRow, Pool,
    Store,
};
use crate::search::{words, FoundHead, FoundModel, ModelCounts, ModelPage};
use crate::{
    Audience, MetaError, ModelFilter, ModelIndex, ModelSort, ModelStart, Repo, Result, SearchStore,
};

/// Placeholders that [`scope_sql`] uses; the page and the counts number their own after them.
const SCOPE_BINDS: usize = 12;
const REPO_COLUMNS: &str = "r.id, r.namespace, r.name, r.visibility, r.storage_backend, \
     r.default_branch, r.state, r.deleted_at";
const HEAD_COLUMNS: &str = "s.updated_at AS head_updated_at, s.files AS head_files, \
     s.bytes AS head_bytes, s.topic AS head_topic";
const FROM_MODELS: &str = "FROM repos r LEFT JOIN repo_search s ON s.repo_id = r.id";
const HEAD_OF_REPO: &str = "SELECT h.revision_id FROM repos r JOIN refs h \
     ON h.repo_id = r.id AND h.name = ('refs/heads/' || r.default_branch) WHERE r.id = $1";
const UPSERT_INDEX: &str = "INSERT INTO repo_search \
     (repo_id, revision_id, updated_at, files, bytes, topic, body) \
     VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (repo_id) DO UPDATE SET \
     revision_id = excluded.revision_id, updated_at = excluded.updated_at, \
     files = excluded.files, bytes = excluded.bytes, topic = excluded.topic, body = excluded.body";
const DELETE_FACETS: &str = "DELETE FROM repo_facets WHERE repo_id = $1";
const INSERT_FACET: &str =
    "INSERT INTO repo_facets (repo_id, kind, value) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING";
const MODELS_TO_INDEX: &str = "SELECT r.id, r.namespace, r.name, r.visibility, \
     r.storage_backend, r.default_branch, r.state, r.deleted_at, h.revision_id AS head \
     FROM repos r JOIN refs h ON h.repo_id = r.id AND h.name = ('refs/heads/' || r.default_branch) \
     LEFT JOIN repo_search s ON s.repo_id = r.id \
     WHERE (s.id IS NULL OR s.revision_id <> h.revision_id) \
     AND (CAST($1 AS TEXT) IS NULL OR r.id > $1) ORDER BY r.id LIMIT $2";

/// The values that [`scope_sql`] binds, in placeholder order.
struct Scope {
    everything: i64,
    signed_in: i64,
    namespaces: String,
    repos: String,
    only_namespaces: String,
    text: Option<String>,
    words: Option<String>,
    category: Option<String>,
    library: Option<String>,
    license: Option<String>,
    owner: Option<String>,
    tags: String,
}

impl Scope {
    fn new(audience: &Audience, filter: &ModelFilter) -> Result<Self> {
        let text = filter.text.trim();
        Ok(Self {
            everything: i64::from(audience.everything),
            signed_in: i64::from(audience.signed_in),
            namespaces: encode_list(&audience.namespaces)?,
            repos: encode_list(&audience.repos)?,
            only_namespaces: encode_list(&audience.only_namespaces)?,
            text: (!text.is_empty()).then(|| text.to_owned()),
            words: fts_query(text),
            category: filter.category.clone(),
            library: filter.library.clone(),
            license: filter.license.clone(),
            owner: filter.owner.clone(),
            tags: encode_list(&filter.tags)?,
        })
    }

    /// Bind the values in placeholder order. Every filter is bound, a missing one as NULL.
    fn bind<'q>(&'q self, query: Query<'q, Db, DbArguments>) -> Query<'q, Db, DbArguments> {
        query
            .bind(self.everything)
            .bind(self.signed_in)
            .bind(self.namespaces.as_str())
            .bind(self.repos.as_str())
            .bind(self.only_namespaces.as_str())
            .bind(self.text.as_deref())
            .bind(self.words.as_deref())
            .bind(self.category.as_deref())
            .bind(self.library.as_deref())
            .bind(self.license.as_deref())
            .bind(self.owner.as_deref())
            .bind(self.tags.as_str())
    }
}

/// The search for index text in which every word begins a word, or `None` when the text has no
/// words.
fn fts_query(text: &str) -> Option<String> {
    let list: Vec<String> = words(text).collect();
    (!list.is_empty()).then(|| word_query(list.into_iter()))
}

/// The facet filter on `kind`, bound as `$placeholder`; NULL switches it off.
fn facet_sql(placeholder: usize, kind: &str) -> String {
    format!(
        "(CAST(${placeholder} AS TEXT) IS NULL OR EXISTS (SELECT 1 FROM repo_facets f \
         WHERE f.repo_id = r.id AND f.kind = '{kind}' AND f.value = ${placeholder}))"
    )
}

/// The condition that every value of the JSON array bound as `$placeholder` is on the model. A
/// license needs its prefix, so that it is not taken for a tag.
fn tags_sql(placeholder: usize) -> String {
    let wanted = json_rows(placeholder);
    format!(
        "NOT EXISTS (SELECT 1 FROM ({wanted}) wanted WHERE NOT EXISTS \
         (SELECT 1 FROM repo_facets f WHERE f.repo_id = r.id \
         AND ((f.kind <> 'license' AND f.value = wanted.value) \
         OR (f.kind <> 'category' AND f.kind || ':' || f.value = wanted.value))))"
    )
}

/// The repositories one caller may list with the filters: the placeholders are the twelve of
/// [`Scope`], in its order.
fn scope_sql() -> String {
    let only = json_rows(5);
    let namespaces = json_rows(3);
    let repos = json_rows(4);
    let contains = text_contains("r.namespace || '/' || r.name", 6);
    let matches = words_match(7);
    format!(
        "(NOT EXISTS ({only}) OR r.namespace IN ({only})) AND r.state = 'active' \
         AND (CAST($1 AS BIGINT) = 1 OR r.visibility IN ('public', 'view_only', 'gated') \
         OR (CAST($2 AS BIGINT) = 1 AND r.visibility = 'internal') \
         OR r.namespace IN ({namespaces}) OR r.id IN ({repos})) \
         AND (CAST($6 AS TEXT) IS NULL OR {contains} \
         OR (CAST($7 AS TEXT) IS NOT NULL AND {matches})) \
         AND (CAST($11 AS TEXT) IS NULL OR r.namespace = $11) \
         AND {} AND {} AND {} AND {}",
        facet_sql(8, "category"),
        facet_sql(9, "library"),
        facet_sql(10, "license"),
        tags_sql(12),
    )
}

/// The order of a list. Repositories without a head come last in the two orders that read it.
fn order_sql(sort: ModelSort) -> &'static str {
    match sort {
        ModelSort::Updated => {
            "CASE WHEN s.id IS NULL THEN 1 ELSE 0 END, s.updated_at DESC, r.namespace, r.name"
        }
        ModelSort::Name => "r.namespace, r.name",
        ModelSort::Size => {
            "CASE WHEN s.id IS NULL THEN 1 ELSE 0 END, s.bytes DESC, r.namespace, r.name"
        }
    }
}

fn to_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| MetaError::Invalid("value is too large".to_owned()))
}

fn unsigned(row: &DbRow, column: &str) -> Result<u64> {
    let value: i64 = row.try_get(column)?;
    u64::try_from(value).map_err(|_| MetaError::Invalid(format!("stored {column} is negative")))
}

fn found_from_row(row: &DbRow) -> Result<FoundModel> {
    let repo = repo_from_row(row)?;
    let head = match row.try_get::<Option<String>, _>("head_updated_at")? {
        None => None,
        Some(updated_at) => Some(FoundHead {
            updated_at,
            files: unsigned(row, "head_files")?,
            bytes: unsigned(row, "head_bytes")?,
            topic: row.try_get("head_topic")?,
        }),
    };
    Ok(FoundModel { repo, head })
}

/// The `(value, count)` pairs of the rows of a counting statement.
fn counted(rows: &[DbRow]) -> Result<Vec<(String, u64)>> {
    rows.iter()
        .map(|row| {
            let value: String = row.try_get("value")?;
            let count: i64 = row.try_get("n")?;
            let count = u64::try_from(count).unwrap_or(0);
            Ok((value, count))
        })
        .collect()
}

/// The facets of an index, each as its kind and value. Empty values are not stored.
fn facets(index: &ModelIndex) -> Vec<(&'static str, &str)> {
    let mut out: Vec<(&'static str, &str)> = index
        .categories
        .iter()
        .map(|value| ("category", value.as_str()))
        .collect();
    out.extend(
        index
            .library
            .iter()
            .map(|value| ("library", value.as_str())),
    );
    out.extend(
        index
            .license
            .iter()
            .map(|value| ("license", value.as_str())),
    );
    out.retain(|(_, value)| !value.is_empty());
    out
}

async fn replace_index(pool: &Pool, index: &ModelIndex) -> Result<bool> {
    let mut tx = begin_write(pool).await?;
    let repo = index.repo_id.to_string();
    let revision = index.revision.to_string();
    let head: Option<String> = sqlx::query_scalar(HEAD_OF_REPO)
        .bind(&repo)
        .fetch_optional(&mut *tx)
        .await?;
    if head.as_deref() != Some(revision.as_str()) {
        return Ok(false);
    }
    sqlx::query(UPSERT_INDEX)
        .bind(&repo)
        .bind(&revision)
        .bind(&index.updated_at)
        .bind(to_i64(index.files)?)
        .bind(to_i64(index.bytes)?)
        .bind(index.categories.first().map(String::as_str))
        .bind(&index.body)
        .execute(&mut *tx)
        .await?;
    sqlx::query(DELETE_FACETS)
        .bind(&repo)
        .execute(&mut *tx)
        .await?;
    for (kind, value) in facets(index) {
        sqlx::query(INSERT_FACET)
            .bind(&repo)
            .bind(kind)
            .bind(value)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(true)
}

async fn find(
    pool: &Pool,
    scope: &Scope,
    sort: ModelSort,
    start: &ModelStart,
    limit: u32,
) -> Result<Vec<FoundModel>> {
    let (offset, after) = match start {
        ModelStart::Skip(offset) => (to_i64(*offset)?, None),
        ModelStart::After(namespace, name) if sort == ModelSort::Name => {
            (0, Some((namespace, name)))
        }
        ModelStart::After(..) => {
            return Err(MetaError::Invalid(
                "only the name order can start after a name".to_owned(),
            ))
        }
    };
    let (limit_at, offset_at) = (SCOPE_BINDS + 1, SCOPE_BINDS + 2);
    let beyond = if after.is_some() {
        format!(
            "AND (r.namespace, r.name) > (${}, ${})",
            offset_at + 1,
            offset_at + 2
        )
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT {REPO_COLUMNS}, {HEAD_COLUMNS} {FROM_MODELS} WHERE {} {beyond} \
         ORDER BY {} LIMIT ${limit_at} OFFSET ${offset_at}",
        scope_sql(),
        order_sql(sort),
    );
    let mut query = scope
        .bind(sqlx::query(AssertSqlSafe(sql)))
        .bind(i64::from(limit))
        .bind(offset);
    if let Some((namespace, name)) = after {
        query = query.bind(namespace).bind(name);
    }
    let rows = query.fetch_all(pool).await?;
    rows.iter().map(found_from_row).collect()
}

async fn total(pool: &Pool, scope: &Scope) -> Result<u64> {
    let sql = format!("SELECT COUNT(*) {FROM_MODELS} WHERE {}", scope_sql());
    let row = scope
        .bind(sqlx::query(AssertSqlSafe(sql)))
        .fetch_one(pool)
        .await?;
    let count: i64 = row.try_get(0)?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// The values of one facet kind among the matching repositories, most common first.
async fn facet_counts(
    pool: &Pool,
    scope: &Scope,
    kind: &'static str,
    limit: u32,
) -> Result<Vec<(String, u64)>> {
    let sql = format!(
        "SELECT k.value AS value, COUNT(*) AS n {FROM_MODELS} \
         JOIN repo_facets k ON k.repo_id = r.id AND k.kind = ${} \
         WHERE {} GROUP BY k.value ORDER BY n DESC, k.value LIMIT ${}",
        SCOPE_BINDS + 1,
        scope_sql(),
        SCOPE_BINDS + 2,
    );
    let rows = scope
        .bind(sqlx::query(AssertSqlSafe(sql)))
        .bind(kind)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    counted(&rows)
}

/// The namespaces of the matching repositories, most common first.
async fn owner_counts(pool: &Pool, scope: &Scope, limit: u32) -> Result<Vec<(String, u64)>> {
    let sql = format!(
        "SELECT r.namespace AS value, COUNT(*) AS n {FROM_MODELS} WHERE {} \
         GROUP BY r.namespace ORDER BY n DESC, r.namespace LIMIT ${}",
        scope_sql(),
        SCOPE_BINDS + 1,
    );
    let rows = scope
        .bind(sqlx::query(AssertSqlSafe(sql)))
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    counted(&rows)
}

#[async_trait]
impl SearchStore for Store {
    async fn index_model(&self, index: ModelIndex) -> Result<bool> {
        replace_index(&self.pool, &index).await
    }

    async fn models_to_index(
        &self,
        after: Option<EntityId>,
        limit: u32,
    ) -> Result<Vec<(Repo, Digest)>> {
        let after = after.map(|id| id.to_string());
        let rows = sqlx::query(MODELS_TO_INDEX)
            .bind(after.as_deref())
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| {
                let head: String = row.try_get("head")?;
                let revision: Digest = stored(&head, "revision id")?;
                Ok((repo_from_row(row)?, revision))
            })
            .collect()
    }

    async fn find_models(
        &self,
        audience: &Audience,
        filter: &ModelFilter,
        sort: ModelSort,
        start: ModelStart,
        limit: u32,
    ) -> Result<ModelPage> {
        let scope = Scope::new(audience, filter)?;
        let models = find(&self.pool, &scope, sort, &start, limit).await?;
        let total = total(&self.pool, &scope).await?;
        Ok(ModelPage { models, total })
    }

    async fn count_models(
        &self,
        audience: &Audience,
        filter: &ModelFilter,
        limit: u32,
    ) -> Result<ModelCounts> {
        let scope = Scope::new(audience, filter)?;
        Ok(ModelCounts {
            categories: facet_counts(&self.pool, &scope, "category", limit).await?,
            libraries: facet_counts(&self.pool, &scope, "library", limit).await?,
            licenses: facet_counts(&self.pool, &scope, "license", limit).await?,
            owners: owner_counts(&self.pool, &scope, limit).await?,
        })
    }
}
