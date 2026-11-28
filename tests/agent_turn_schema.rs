// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! Schema-level tests for the `agent_turn` columns (DESIGN.md §4.1).
//!
//! The step's rules are unit-tested in `steps_agent`. These cover the other
//! half: that the table can record a caller and a credential REFERENCE, and
//! that a credential is a reference rather than a token.
//!
//! Pattern: runtime-skip when PostgreSQL is unreachable, never `#[ignore]`.

async fn db_pool() -> Option<sqlx::PgPool> {
    let url = std::env::var("SENTIN8_FLOW_DB_DSN")
        .unwrap_or_else(|_| "postgres://sentin8:sentin8@localhost:5432/sentin8".to_string());
    match sqlx::postgres::PgPool::connect(&url).await {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("skipping flow schema tests - PostgreSQL unreachable: {e}");
            None
        }
    }
}

/// Run `body` with the flow schema's tenant context set, then roll back.
macro_rules! in_env {
    ($pool:expr, $env:expr, |$tx:ident| $body:block) => {{
        let mut $tx = $pool.begin().await.unwrap();
        sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind($env)
            .execute(&mut *$tx)
            .await
            .unwrap();
        let out = async $body.await;
        $tx.rollback().await.ok();
        out
    }};
}

#[tokio::test]
async fn a_workflow_records_the_caller_and_a_credential_reference() {
    let Some(pool) = db_pool().await else {
        return;
    };
    let env_id = sentin8_test_env(&pool).await;

    in_env!(&pool, env_id, |tx| {
        sqlx::query(
            "INSERT INTO flow.workflows
                (env_id, domain, logic_id, logic, input, caller_sub, caller_credential)
             VALUES ($1,'sentin8','agent-demo','{}','{}','user-1','secrets://flow/caller')",
        )
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("workflow with a caller");

        let (sub, cred): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT caller_sub, caller_credential FROM flow.workflows WHERE logic_id = 'agent-demo'",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            sub.as_deref(),
            Some("user-1"),
            "the caller must be attributable"
        );
        assert!(
            cred.as_deref().unwrap_or("").starts_with("secrets://"),
            "the credential must be a reference, never a raw token"
        );
    });
}

#[tokio::test]
async fn a_service_created_workflow_honestly_records_no_caller() {
    let Some(pool) = db_pool().await else {
        return;
    };
    let env_id = sentin8_test_env(&pool).await;

    in_env!(&pool, env_id, |tx| {
        // A workflow created by a service alone has no caller and no
        // credential. Recording NULL is what lets an `agent_turn` step fail
        // with a clear reason instead of borrowing an identity.
        sqlx::query(
            "INSERT INTO flow.workflows (env_id, domain, logic_id, logic, input)
             VALUES ($1,'sentin8','no-caller','{}','{}')",
        )
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("workflow without a caller");

        let sub: Option<String> = sqlx::query_scalar(
            "SELECT caller_sub FROM flow.workflows WHERE logic_id = 'no-caller'",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(
            sub.is_none(),
            "absent is the honest value, not a placeholder"
        );
    });
}

/// Seed a throwaway env so the tenant-scoped inserts have a context.
async fn sentin8_test_env(pool: &sqlx::PgPool) -> uuid::Uuid {
    let org_id = uuid::Uuid::new_v4();
    let env_id = uuid::Uuid::new_v4();
    let mut tx = pool.begin().await.unwrap();
    let _ = sqlx::query(
        "INSERT INTO sys.organizations (id, slug, display_name, domain) VALUES ($1,$2,$2,$3)",
    )
    .bind(org_id)
    .bind(format!("org-{}", org_id.simple()))
    .bind(format!("org-{}.test", org_id.simple()))
    .execute(&mut *tx)
    .await;
    let _ = sqlx::query(
        "INSERT INTO sys.environments (id, org_id, slug, display_name) VALUES ($1,$2,$3,$4)",
    )
    .bind(env_id)
    .bind(org_id)
    .bind(format!("env-{}", env_id.simple()))
    .bind(format!("Env {}", env_id.simple()))
    .execute(&mut *tx)
    .await;
    tx.commit().await.unwrap();
    env_id
}

#[tokio::test]
async fn the_store_round_trips_the_caller_and_credential() {
    let Some(pool) = db_pool().await else {
        return;
    };
    let env_id = sentin8_test_env(&pool).await;

    // Through the real store function, not raw SQL: a mismatch between the
    // INSERT column list and the row mapping is invisible to raw-SQL tests and
    // is exactly how `caller_credential_ref` vs `caller_credential` slipped
    // through once.
    let record = sentin8_flow_server::store::insert_workflow(
        &pool,
        env_id,
        "sentin8",
        "roundtrip",
        &sentin8_flow_server::types::LogicVersion::default(),
        &serde_json::json!({}),
        &sentin8_flow_server::types::CallbackConfig::default(),
        None,
        Some("user-42"),
        Some("secrets://flow/caller"),
    )
    .await
    .expect("insert through the store");

    assert_eq!(record.caller_sub.as_deref(), Some("user-42"));
    assert_eq!(
        record.caller_credential.as_deref(),
        Some("secrets://flow/caller"),
        "the credential reference must survive the round trip"
    );

    // And re-reading it (the path the engine uses) returns the same values.
    let fetched = sentin8_flow_server::store::get_workflow(&pool, env_id, record.id)
        .await
        .expect("read back");

    assert_eq!(fetched.caller_sub, record.caller_sub);
    assert_eq!(fetched.caller_credential, record.caller_credential);

    // Clean up so repeated runs do not accumulate rows.
    sqlx::query("DELETE FROM flow.workflows WHERE id = $1")
        .bind(record.id)
        .execute(&pool)
        .await
        .ok();
}

// ── Store behaviour beyond the caller columns ────────────────────────────────

#[tokio::test]
async fn a_replayed_create_dedupes_while_the_original_is_pending() {
    let Some(pool) = db_pool().await else {
        return;
    };
    let env_id = sentin8_test_env(&pool).await;
    let logic = sentin8_flow_server::types::LogicVersion::default();
    let cb = sentin8_flow_server::types::CallbackConfig::default();

    // Create idempotency (DESIGN §6): an at-least-once producer replaying the
    // same create must not spawn a second run.
    let first = sentin8_flow_server::store::insert_workflow(
        &pool,
        env_id,
        "sentin8",
        "dedupe",
        &logic,
        &serde_json::json!({}),
        &cb,
        Some("corr-1"),
        Some("user-1"),
        None,
    )
    .await
    .expect("first create");

    let second = sentin8_flow_server::store::insert_workflow(
        &pool,
        env_id,
        "sentin8",
        "dedupe",
        &logic,
        &serde_json::json!({}),
        &cb,
        Some("corr-1"),
        Some("user-1"),
        None,
    )
    .await
    .expect("replayed create");

    assert_eq!(
        first.id, second.id,
        "a replayed create must return the original workflow"
    );

    sqlx::query("DELETE FROM flow.workflows WHERE id = $1")
        .bind(first.id)
        .execute(&pool)
        .await
        .ok();
}

#[tokio::test]
async fn a_different_correlation_id_creates_a_new_workflow() {
    let Some(pool) = db_pool().await else {
        return;
    };
    let env_id = sentin8_test_env(&pool).await;
    let logic = sentin8_flow_server::types::LogicVersion::default();
    let cb = sentin8_flow_server::types::CallbackConfig::default();

    let mut ids = Vec::new();
    for corr in ["c-a", "c-b"] {
        let r = sentin8_flow_server::store::insert_workflow(
            &pool,
            env_id,
            "sentin8",
            "distinct",
            &logic,
            &serde_json::json!({}),
            &cb,
            Some(corr),
            None,
            None,
        )
        .await
        .expect("create");
        ids.push(r.id);
    }
    assert_ne!(
        ids[0], ids[1],
        "distinct correlation ids are distinct business transactions"
    );

    for id in ids {
        sqlx::query("DELETE FROM flow.workflows WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .ok();
    }
}

#[tokio::test]
async fn list_workflows_is_scoped_to_its_env() {
    let Some(pool) = db_pool().await else {
        return;
    };
    let env_a = sentin8_test_env(&pool).await;
    let env_b = sentin8_test_env(&pool).await;
    let logic = sentin8_flow_server::types::LogicVersion::default();
    let cb = sentin8_flow_server::types::CallbackConfig::default();

    let seeded = sentin8_flow_server::store::insert_workflow(
        &pool,
        env_a,
        "sentin8",
        "visible",
        &logic,
        &serde_json::json!({}),
        &cb,
        None,
        None,
        None,
    )
    .await
    .expect("seed");

    // The other env must not see it. RLS is the backstop; the query's own
    // env predicate is the primary filter, and this asserts the pair.
    let in_b = sentin8_flow_server::store::list_workflows(&pool, env_b, None, None, None)
        .await
        .expect("list");
    assert!(
        !in_b.iter().any(|w| w.id == seeded.id),
        "workflows must not leak across envs"
    );

    let in_a = sentin8_flow_server::store::list_workflows(&pool, env_a, None, None, None)
        .await
        .expect("list");
    assert!(
        in_a.iter().any(|w| w.id == seeded.id),
        "the owner env must see its own workflow"
    );

    sqlx::query("DELETE FROM flow.workflows WHERE id = $1")
        .bind(seeded.id)
        .execute(&pool)
        .await
        .ok();
}
