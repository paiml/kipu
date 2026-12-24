// SPDX-License-Identifier: Apache-2.0
//! Tests of the PostgreSQL store against a real server. `scripts/postgres-conformance.sh` starts
//! one in a throwaway container and runs them; each test works in a database of its own.

use std::sync::Arc;

use sqlx::{Connection, Executor, PgConnection};

use super::PgStore;
use crate::conformance::run_conformance;
use crate::MetadataStore;

/// A store on a new, empty database of the server that `KIPU_TEST_POSTGRES_URL` names. The
/// variable holds an address without a database name.
async fn fresh(name: &str) -> PgStore {
    let base = std::env::var("KIPU_TEST_POSTGRES_URL").expect("KIPU_TEST_POSTGRES_URL is set");
    let mut admin = PgConnection::connect(&format!("{base}/postgres"))
        .await
        .expect("connect to the server");
    let database = format!("kipu_{name}_{}", uuid::Uuid::now_v7().simple());
    let create = format!("CREATE DATABASE {database}");
    admin
        .execute(sqlx::AssertSqlSafe(create))
        .await
        .expect("create the database");
    PgStore::open(&format!("{base}/{database}"), None)
        .await
        .expect("open the store")
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn passes_the_conformance_suite() {
    let store = fresh("conformance").await;
    run_conformance(Arc::new(store)).await.expect("conformance");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn one_server_at_a_time_holds_the_database() {
    let first = fresh("lock").await;
    let second = PgStore::connect(first.options.clone())
        .await
        .expect("open again");
    assert!(first.claim_server().await.expect("claim"));
    assert!(first.claim_server().await.expect("claim again"));
    assert!(!second.claim_server().await.expect("claim from another"));
    drop(first);
    let mut taken = false;
    for _ in 0..50 {
        taken = second
            .claim_server()
            .await
            .expect("claim after the first ended");
        if taken {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(taken, "the lock ends with the server that held it");
}
