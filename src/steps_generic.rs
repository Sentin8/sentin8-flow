// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! 7 built-in generic step executors, handled in-process by Flow.
//!
//! | Kind | Executor |
//! |------|----------|
//! | `BasicStep` | BasicStepExecutor |
//! | `HTTPStep` | HttpStepExecutor |
//! | `HTTPAsyncStep` | HttpAsyncStepExecutor |
//! | `ManualDecisionStep` | ManualDecisionStepExecutor |
//! | `ScheduleInstructionStep` | ScheduleInstructionStepExecutor |
//! | `InitiateInstructionStep` | InitiateInstructionStepExecutor |
//! | `SequenceStep` | SequenceStepExecutor |

use sentin8_flow_sdk::contracts::WorkflowState;
use serde::{Deserialize, Serialize};

use crate::types::{StepContext, StepResult};

/// Outcome of a built-in executor - either proceed or pause the workflow.
pub enum StepOutcome {
    /// Continue to the next step with the result.
    Proceed(StepResult),
    /// Pause the workflow until a decision arrives (optional deadline).
    Waiting(StepResult, Option<chrono::DateTime<chrono::Utc>>),
}

pub(crate) fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339()
}

// ── BasicStep ────────────────────────────────────────────────────────────

/// Execute a BasicStep. If the step config contains a `wasmModuleId` and
/// `hook`, calls Func; otherwise it's a no-op (success).
/// Execute basic.
pub async fn execute_basic(
    sc: &StepContext,
    config: Option<&serde_json::Value>,
    func_client: &Option<sentin8_func_sdk::client::FuncClient>,
    callback: &crate::types::CallbackConfig,
) -> StepOutcome {
    let started = now_iso();
    let module_id = config
        .and_then(|c| c.get("wasmModuleId"))
        .and_then(|v| v.as_str());
    let hook = config.and_then(|c| c.get("hook")).and_then(|v| v.as_str());
    if let (Some(client), Some(mid), Some(h)) = (func_client.as_ref(), module_id, hook) {
        let ctx = serde_json::json!({
            "workflow_id" : sc.workflow_id,
            "logic_id" : sc.logic_id,
            "step_name" : sc.current_step,
            "input": sc.input,
            "user_data" : sc.user_data,
        });
        let result = crate::func_integration::execute_wasm(
            client,
            mid,
            h,
            ctx,
            Some(&callback.base_url),
            Some(&callback.auth_token),
            Some(&callback.internal_path),
            Some(&callback.host_functions),
        )
        .await;
        let ended = now_iso();
        return match result {
            Ok(output) => StepOutcome::Proceed(StepResult {
                step_name: sc.current_step.clone(),
                kind: "BasicStep".into(),
                status: "success".into(),
                output: Some(output),
                error: None,
                next_step: None,
                started_at: started,
                ended_at: ended,
            }),
            Err(e) => StepOutcome::Proceed(StepResult::failure(
                &sc.current_step,
                "BasicStep",
                &started,
                &ended,
                &e.to_string(),
            )),
        };
    }
    let ended = now_iso();
    StepOutcome::Proceed(StepResult::success(
        &sc.current_step,
        "BasicStep",
        &started,
        &ended,
    ))
}

// ── HTTPStep ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct HttpStepConfig {
    url: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    body: Option<serde_json::Value>,
    #[serde(default)]
    #[allow(dead_code)]
    timeout_ms: Option<u64>,
}

fn default_method() -> String {
    "GET".into()
}

/// Execute http.
pub async fn execute_http(sc: &StepContext, config: Option<&serde_json::Value>) -> StepOutcome {
    let started = now_iso();
    let cfg: Option<HttpStepConfig> = config.and_then(|c| serde_json::from_value(c.clone()).ok());
    let Some(cfg) = cfg else {
        let ended = now_iso();
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "HTTPStep",
            &started,
            &ended,
            "missing or invalid config",
        ));
    };
    // the step URL is tenant-authored; ride the egress guard
    // (https only, no redirects, bounded, interior addresses refused) while
    // keeping the correlation-id propagation the HTTP client provides.
    // Validate the target eagerly: a literal interior address is refused
    // before the connector (hardening §3.22.7).
    if let Err(e) = sentin8::middleware::outbound_fetch::validate_target(&cfg.url) {
        let ended = now_iso();
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "HTTPStep",
            &started,
            &ended,
            &format!("egress guard: {e}"),
        ));
    }
    let client = match sentin8::middleware::outbound_fetch::guarded_client() {
        Ok(c) => sentin8::middleware::http_client::Sentin8HttpClient::from_client(c),
        Err(e) => {
            let ended = now_iso();
            return StepOutcome::Proceed(StepResult::failure(
                &sc.current_step,
                "HTTPStep",
                &started,
                &ended,
                &format!("egress guard: {e}"),
            ));
        }
    };
    let mut req = match cfg.method.to_uppercase().as_str() {
        "POST" => client.post(&cfg.url),
        "PUT" => client.put(&cfg.url),
        "DELETE" => client.delete(&cfg.url),
        _ => client.get(&cfg.url),
    };
    for (k, v) in &cfg.headers {
        req = req.header(k, v);
    }
    if let Some(b) = cfg.body.as_ref() {
        req = req.json(b);
    }
    let result = req.send().await;
    let ended = now_iso();
    match result {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let output = serde_json::json!({ "status": status.as_u16(), "body": body });
            StepOutcome::Proceed(StepResult {
                step_name: sc.current_step.clone(),
                kind: "HTTPStep".into(),
                status: if status.is_success() {
                    "success".into()
                } else {
                    "failed".into()
                },
                output: Some(output),
                error: if status.is_success() {
                    None
                } else {
                    Some(format!("HTTP {status}"))
                },
                next_step: None,
                started_at: started,
                ended_at: ended,
            })
        }
        Err(e) => StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "HTTPStep",
            &started,
            &ended,
            &e.to_string(),
        )),
    }
}

// ── HTTPAsyncStep ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct HttpAsyncStepConfig {
    url: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    body: Option<serde_json::Value>,
}

/// Execute http async.
pub async fn execute_http_async(
    sc: &StepContext,
    config: Option<&serde_json::Value>,
) -> StepOutcome {
    let started = now_iso();
    let cfg: Option<HttpAsyncStepConfig> =
        config.and_then(|c| serde_json::from_value(c.clone()).ok());
    let ended = now_iso();
    let Some(cfg) = cfg else {
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "HTTPAsyncStep",
            &started,
            &ended,
            "missing config",
        ));
    };
    // the step URL is tenant-authored; ride the egress guard.
    // Validate the target eagerly: a literal interior address is refused
    // before the connector (hardening §3.22.7).
    if let Err(e) = sentin8::middleware::outbound_fetch::validate_target(&cfg.url) {
        let ended = now_iso();
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "HTTPAsyncStep",
            &started,
            &ended,
            &format!("egress guard: {e}"),
        ));
    }
    let client = match sentin8::middleware::outbound_fetch::guarded_client() {
        Ok(c) => sentin8::middleware::http_client::Sentin8HttpClient::from_client(c),
        Err(e) => {
            let ended = now_iso();
            return StepOutcome::Proceed(StepResult::failure(
                &sc.current_step,
                "HTTPAsyncStep",
                &started,
                &ended,
                &format!("egress guard: {e}"),
            ));
        }
    };
    let mut req = match cfg.method.to_uppercase().as_str() {
        "POST" => client.post(&cfg.url),
        "PUT" => client.put(&cfg.url),
        "DELETE" => client.delete(&cfg.url),
        _ => client.get(&cfg.url),
    };
    for (k, v) in &cfg.headers {
        req = req.header(k, v);
    }
    if let Some(b) = cfg.body.as_ref() {
        req = req.json(b);
    }
    // Fire and forget - workflow waits for callback to /v1/internal/callbacks/async
    let _ = req.send().await;
    StepOutcome::Waiting(
        StepResult::waiting(&sc.current_step, "HTTPAsyncStep", &started, &ended),
        None,
    )
}

// ── ManualDecisionStep ───────────────────────────────────────────────────

/// Execute manual decision.
pub async fn execute_manual_decision(sc: &StepContext) -> StepOutcome {
    let started = now_iso();
    let ended = now_iso();
    StepOutcome::Waiting(
        StepResult::waiting(&sc.current_step, "ManualDecisionStep", &started, &ended),
        None,
    )
}

// ── ScheduleInstructionStep ───────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct ScheduleStepConfig {
    #[serde(default)]
    delay_seconds: Option<i64>,
    #[serde(default)]
    scheduled_at: Option<String>,
}

/// Execute schedule instruction.
pub async fn execute_schedule_instruction(
    sc: &StepContext,
    config: Option<&serde_json::Value>,
) -> StepOutcome {
    let started = now_iso();
    let ended = now_iso();
    let cfg: Option<ScheduleStepConfig> =
        config.and_then(|c| serde_json::from_value(c.clone()).ok());
    let scheduled_at = cfg.and_then(|c| {
        if let Some(secs) = c.delay_seconds {
            Some(chrono::Utc::now() + chrono::Duration::seconds(secs))
        } else if let Some(ts) = c.scheduled_at {
            chrono::DateTime::parse_from_rfc3339(&ts)
                .ok()
                .map(|dt| dt.with_timezone(&chrono::Utc))
        } else {
            None
        }
    });
    StepOutcome::Waiting(
        StepResult::waiting(
            &sc.current_step,
            "ScheduleInstructionStep",
            &started,
            &ended,
        ),
        scheduled_at,
    )
}

// ── WaitStep ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct WaitStepConfig {
    /// Delay from now, in seconds.
    #[serde(default)]
    delay_seconds: Option<i64>,
    /// Absolute resume time (RFC 3339) - overrides `delay_seconds`.
    #[serde(default)]
    wait_until: Option<String>,
}

/// Park the workflow until a point in time. The engine parks the workflow
/// in state `waiting` with `scheduled_at` set; Sentin8:Cron resumes due
/// workflows through `POST /v1/internal/schedules/run` (flow DESIGN §5).
/// Distinct from `ScheduleInstructionStep`: Wait is a first-class park for
/// the CURRENT workflow (the wait is the business intent), while schedule
/// is the instruction-shaped alias kept for existing definitions.
pub async fn execute_wait(sc: &StepContext, config: Option<&serde_json::Value>) -> StepOutcome {
    let started = now_iso();
    let ended = now_iso();
    let cfg: Option<WaitStepConfig> = config.and_then(|c| serde_json::from_value(c.clone()).ok());
    let scheduled_at = cfg.and_then(|c| {
        if let Some(secs) = c.delay_seconds {
            Some(chrono::Utc::now() + chrono::Duration::seconds(secs))
        } else if let Some(ts) = c.wait_until {
            chrono::DateTime::parse_from_rfc3339(&ts)
                .ok()
                .map(|dt| dt.with_timezone(&chrono::Utc))
        } else {
            None
        }
    });
    if scheduled_at.is_none() {
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "WaitStep",
            &started,
            &ended,
            "missing config - one of delay_seconds or wait_until is required",
        ));
    }
    StepOutcome::Waiting(
        StepResult::waiting(&sc.current_step, "WaitStep", &started, &ended),
        scheduled_at,
    )
}

// ── InitiateInstructionStep ──────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
struct InitiateStepConfig {
    /// The child domain (the owning service's identity, e.g.
    /// `sentin8:sys`) - the child workflow's proxy-back target. Defaults
    /// to the parent's domain when omitted.
    #[serde(default)]
    domain: Option<String>,
    logic_id: String,
    #[serde(default)]
    input: serde_json::Value,
}

/// Creates a child workflow record via the store. Returns the child ID as output.
/// Execute initiate instruction.
pub async fn execute_initiate_instruction(
    sc: &StepContext,
    config: Option<&serde_json::Value>,
    pool: &sqlx::PgPool,
    callback: &crate::types::CallbackConfig,
) -> StepOutcome {
    let started = now_iso();
    let ended = now_iso();
    let cfg: Option<InitiateStepConfig> =
        config.and_then(|c| serde_json::from_value(c.clone()).ok());
    let Some(cfg) = cfg else {
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "InitiateInstructionStep",
            &started,
            &ended,
            "missing config",
        ));
    };
    // The child inherits the parent's correlation_id (the spawn is part of
    // the same business transaction - a replayed parent create returns the
    // original pending child instead of spawning a duplicate run; flow
    // DESIGN §6 create idempotency).
    let child = crate::store::insert_workflow(
        pool,
        sc.env_id,
        cfg.domain.as_deref().unwrap_or(&sc.domain),
        &cfg.logic_id,
        &crate::types::LogicVersion::default(),
        &cfg.input,
        callback,
        sc.correlation_id.as_deref(),
        // The child runs for the same principal as its parent: a spawned
        // workflow is part of the same business transaction, and a sub-agent
        // inside it acts for the same user.
        None,
        None,
    )
    .await;
    match child {
        Ok(record) => StepOutcome::Proceed(StepResult {
            step_name: sc.current_step.clone(),
            kind: "InitiateInstructionStep".into(),
            status: "success".into(),
            output: Some(serde_json::json!({ "workflow_id" : record.id })),
            error: None,
            next_step: None,
            started_at: started,
            ended_at: ended,
        }),
        Err(e) => StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "InitiateInstructionStep",
            &started,
            &ended,
            &e.to_string(),
        )),
    }
}

// ── SequenceStep ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct SequenceStepConfig {
    /// Sequence key/namespace.
    #[serde(default)]
    key: String,
}

/// Pattern a sequence key must match: lower-case letters, digits, underscore,
/// at most 64 characters. Pinned in the DB CHECK constraint as well.
const SEQUENCE_KEY_PATTERN: &str = r"^[a-z0-9_]{1,64}$";

/// Validate a `SequenceStep` key (defaults to `default` when absent).
///
/// Returns `Err` with the offending key when it does not match
/// [`SEQUENCE_KEY_PATTERN`]. Called at workflow creation and at execution.
pub fn validate_sequence_key(config: Option<&serde_json::Value>) -> Result<String, String> {
    let cfg: Option<SequenceStepConfig> =
        config.and_then(|c| serde_json::from_value(c.clone()).ok());
    // An absent or empty key means the `default` counter.
    let key = cfg
        .map(|c| c.key)
        .filter(|k| !k.is_empty())
        .unwrap_or_else(|| "default".into());
    let ok = !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !ok {
        return Err(format!(
            "invalid sequence key {key:?}: must match {SEQUENCE_KEY_PATTERN}"
        ));
    }
    Ok(key)
}

/// Validate every `SequenceStep` in a logic definition at workflow creation.
pub fn validate_logic_sequences(steps: &[crate::types::StepDef]) -> Result<(), String> {
    for step in steps {
        if step.kind == "SequenceStep" {
            validate_sequence_key(step.config.as_ref())?;
        }
    }
    Ok(())
}

/// Execute sequence.
pub async fn execute_sequence(
    sc: &StepContext,
    config: Option<&serde_json::Value>,
    pool: &sqlx::PgPool,
) -> StepOutcome {
    let started = now_iso();
    let ended = now_iso();
    // The key is validated before any database work; a bad key fails the step
    // without touching the counter table (DESIGN.md §5, invariant 7).
    let key = match validate_sequence_key(config) {
        Ok(k) => k,
        Err(e) => {
            return StepOutcome::Proceed(StepResult::failure(
                &sc.current_step,
                "SequenceStep",
                &started,
                &ended,
                &e,
            ))
        }
    };
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(_) => {
            return StepOutcome::Proceed(StepResult::failure(
                &sc.current_step,
                "SequenceStep",
                &started,
                &ended,
                "sequence step: database unavailable",
            ))
        }
    };
    if sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(sc.env_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            "SequenceStep",
            &started,
            &ended,
            "sequence step: tenant context failed",
        ));
    }
    let row = sqlx::query(
        "INSERT INTO flow.sequences (env_id, key, value) VALUES ($1, $2, 1) \
         ON CONFLICT (env_id, key) DO UPDATE SET value = flow.sequences.value + 1 \
         RETURNING value",
    )
    .bind(sc.env_id)
    .bind(&key)
    .fetch_one(&mut *tx)
    .await;
    match row {
        Ok(r) => {
            let val: i64 = match sqlx::Row::try_get(&r, "value") {
                Ok(v) => v,
                Err(_) => {
                    return StepOutcome::Proceed(StepResult::failure(
                        &sc.current_step,
                        "SequenceStep",
                        &started,
                        &ended,
                        "sequence step: counter read failed",
                    ))
                }
            };
            let _ = tx.commit().await;
            StepOutcome::Proceed(StepResult {
                step_name: sc.current_step.clone(),
                kind: "SequenceStep".into(),
                status: "success".into(),
                output: Some(serde_json::json!({ "sequence": val })),
                error: None,
                next_step: None,
                started_at: started,
                ended_at: ended,
            })
        }
        Err(_) => {
            let _ = tx.rollback().await;
            StepOutcome::Proceed(StepResult::failure(
                &sc.current_step,
                "SequenceStep",
                &started,
                &ended,
                "sequence step: counter update failed",
            ))
        }
    }
}

// ── Dispatch ─────────────────────────────────────────────────────────────

/// Returns true if the step kind is one of the 7 generic built-in types.
/// Handle is generic.
pub fn is_generic(kind: &str) -> bool {
    matches!(
        kind,
        "BasicStep"
            | "HTTPStep"
            | "HTTPAsyncStep"
            | "ManualDecisionStep"
            | "ScheduleInstructionStep"
            | "WaitStep"
            | "InitiateInstructionStep"
            | "SequenceStep"
    )
}

/// Execute a generic step. Returns a StepOutcome.
#[allow(clippy::too_many_arguments)]
/// Execute generic.
pub async fn execute_generic(
    sc: &StepContext,
    kind: &str,
    config: Option<&serde_json::Value>,
    pool: &sqlx::PgPool,
    func_client: &Option<sentin8_func_sdk::client::FuncClient>,
    callback: &crate::types::CallbackConfig,
) -> StepOutcome {
    match kind {
        "BasicStep" => execute_basic(sc, config, func_client, callback).await,
        "HTTPStep" => execute_http(sc, config).await,
        "HTTPAsyncStep" => execute_http_async(sc, config).await,
        "ManualDecisionStep" => execute_manual_decision(sc).await,
        "ScheduleInstructionStep" => execute_schedule_instruction(sc, config).await,
        "WaitStep" => execute_wait(sc, config).await,
        "InitiateInstructionStep" => execute_initiate_instruction(sc, config, pool, callback).await,
        "SequenceStep" => execute_sequence(sc, config, pool).await,
        _ => StepOutcome::Proceed(StepResult::failure(
            &sc.current_step,
            kind,
            &now_iso(),
            &now_iso(),
            "unknown generic step",
        )),
    }
}

/// Marker for waiting state used by the engine.
/// Handle state waiting.
pub fn state_waiting() -> WorkflowState {
    WorkflowState::Waiting
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(name: &str) -> crate::types::StepContext {
        crate::types::StepContext {
            workflow_id: uuid::Uuid::nil(),
            env_id: uuid::Uuid::nil(),
            domain: "sentin8".into(),
            logic_id: "l".into(),
            state: WorkflowState::Processing,
            current_step: name.into(),
            step_results: Vec::new(),
            input: serde_json::json!({"task": "t"}),
            output: serde_json::Value::Null,
            parameters: std::collections::HashMap::new(),
            user_data: serde_json::Value::Null,
            step_index: 0,
            correlation_id: None,
        }
    }

    #[test]
    fn generic_step_classifier_covers_builtins() {
        assert!(is_generic("HTTPStep"));
        assert!(is_generic("SequenceStep"));
        assert!(is_generic("WaitStep"));
        assert!(!is_generic("PeriodCalculationStep"));
        assert!(!is_generic("UnknownStep"));
    }

    #[test]
    fn the_classifier_admits_every_builtin_and_nothing_else() {
        // Exhaustive over the declared set: a new built-in added to
        // `execute_generic` but not to `is_generic` would silently fall
        // through to the domain proxy-back path and 404.
        for kind in [
            "BasicStep",
            "HTTPStep",
            "HTTPAsyncStep",
            "ManualDecisionStep",
            "ScheduleInstructionStep",
            "WaitStep",
            "InitiateInstructionStep",
            "SequenceStep",
        ] {
            assert!(is_generic(kind), "{kind} must be generic");
        }
        for kind in ["", "agent_turn", "BASICSTEP", "Basic"] {
            assert!(!is_generic(kind), "{kind} must not be generic");
        }
    }

    #[test]
    fn state_waiting_is_the_waiting_state() {
        assert_eq!(state_waiting(), WorkflowState::Waiting);
    }

    #[tokio::test]
    async fn an_unknown_generic_kind_fails_rather_than_succeeding_silently() {
        // A typo in a step kind must surface, not become a no-op that lets the
        // workflow continue as if work had happened.
        let out = execute_generic(
            &ctx("s"),
            "NotAStep",
            None,
            &lazy_pool(),
            &None,
            &callback(),
        )
        .await;
        match out {
            StepOutcome::Proceed(r) => {
                assert_eq!(r.status, "failed");
                assert!(r.error.unwrap_or_default().contains("unknown"));
            }
            _ => panic!("an unknown kind must be a failure"),
        }
    }

    #[tokio::test]
    async fn a_manual_decision_waits() {
        match execute_manual_decision(&ctx("approve")).await {
            StepOutcome::Waiting(r, sched) => {
                assert_eq!(r.status, "waiting");
                assert!(sched.is_none(), "a manual decision has no deadline");
            }
            _ => panic!("a manual decision must park the workflow"),
        }
    }

    #[tokio::test]
    async fn a_wait_step_computes_a_deadline_from_delay_seconds() {
        let cfg = serde_json::json!({ "delay_seconds": 60 });
        match execute_wait(&ctx("w"), Some(&cfg)).await {
            StepOutcome::Waiting(_, Some(at)) => {
                let delta = at - chrono::Utc::now();
                assert!(
                    delta.num_seconds() > 50 && delta.num_seconds() <= 60,
                    "deadline should be ~60s out, got {delta}"
                );
            }
            _ => panic!("delay_seconds must schedule a deadline"),
        }
    }

    #[tokio::test]
    async fn a_wait_step_accepts_an_absolute_deadline() {
        let at = chrono::Utc::now() + chrono::Duration::hours(2);
        let cfg = serde_json::json!({ "wait_until": at.to_rfc3339() });
        match execute_wait(&ctx("w"), Some(&cfg)).await {
            StepOutcome::Waiting(_, Some(got)) => {
                assert!(
                    (got - at).num_seconds().abs() <= 1,
                    "the absolute deadline must be preserved"
                );
            }
            _ => panic!("wait_until must schedule a deadline"),
        }
    }

    #[tokio::test]
    async fn a_wait_step_without_a_deadline_fails_rather_than_parking_forever() {
        // Parking undated would leave the workflow unresumable; the engine
        // needs a target to schedule.
        for cfg in [None, Some(serde_json::json!({}))] {
            match execute_wait(&ctx("w"), cfg.as_ref()).await {
                StepOutcome::Proceed(r) => {
                    assert_eq!(r.status, "failed");
                    assert!(r.error.unwrap_or_default().contains("missing config"));
                }
                _ => panic!("an undated wait must fail"),
            }
        }
    }

    #[tokio::test]
    async fn a_wait_step_rejects_an_unparseable_deadline() {
        let cfg = serde_json::json!({ "wait_until": "not-a-timestamp" });
        match execute_wait(&ctx("w"), Some(&cfg)).await {
            StepOutcome::Proceed(r) => assert_eq!(r.status, "failed"),
            _ => panic!("an unparseable deadline must not schedule a wait"),
        }
    }

    #[tokio::test]
    async fn an_http_step_without_config_fails() {
        // Both the absent and the unparseable case: a step with no URL cannot
        // call anything, and pretending it succeeded would report work that
        // never happened.
        for cfg in [None, Some(serde_json::json!({ "nope": 1 }))] {
            match execute_http(&ctx("h"), cfg.as_ref()).await {
                StepOutcome::Proceed(r) => {
                    assert_eq!(r.status, "failed");
                    assert!(
                        r.error.unwrap_or_default().contains("config"),
                        "the failure must name the config problem"
                    );
                }
                _ => panic!("an HTTP step needs a URL"),
            }
        }
    }

    #[tokio::test]
    async fn a_basic_step_without_a_function_is_a_no_op_success() {
        // A BasicStep with nothing to call is deliberately a success: it is the
        // "do nothing here" marker, not a misconfiguration.
        match execute_basic(&ctx("b"), None, &None, &callback()).await {
            StepOutcome::Proceed(r) => assert_eq!(r.status, "success"),
            _ => panic!("a bare BasicStep must succeed"),
        }
    }

    fn callback() -> crate::types::CallbackConfig {
        crate::types::CallbackConfig::default()
    }

    #[test]
    fn sequence_keys_are_pattern_validated() {
        // Valid: lower-case letters, digits, underscore, up to 64 chars.
        for key in ["default", "invoice_number", "orders_2026", "a"] {
            let cfg = serde_json::json!({ "key": key });
            assert_eq!(
                validate_sequence_key(Some(&cfg)).as_deref(),
                Ok(key),
                "{key} must be accepted"
            );
        }
        // Absent key falls back to `default`; no config is the same.
        assert_eq!(
            validate_sequence_key(Some(&serde_json::json!({}))).as_deref(),
            Ok("default")
        );
        assert_eq!(validate_sequence_key(None).as_deref(), Ok("default"));
        // Invalid: SQL metacharacters, spaces, upper case, leading digit
        // (pattern requires at least one allowed char, digits allowed), and
        // an over-long key.
        for key in [
            "a; DROP TABLE x",
            "a b",
            "A_B",
            "a-b",
            "x'); SELECT 1 --",
            "a\"b",
            "a".repeat(65).as_str(),
        ] {
            let cfg = serde_json::json!({ "key": key });
            assert!(
                validate_sequence_key(Some(&cfg)).is_err(),
                "{key:?} must be rejected"
            );
        }
        // An explicitly empty key means the default counter, not an error.
        let empty = serde_json::json!({ "key": "" });
        assert_eq!(
            validate_sequence_key(Some(&empty)).as_deref(),
            Ok("default")
        );
    }

    #[test]
    fn logic_sequence_validation_covers_every_sequence_step() {
        use crate::types::StepDef;
        let ok = vec![
            StepDef {
                name: "s1".into(),
                kind: "SequenceStep".into(),
                config: Some(serde_json::json!({ "key": "invoice" })),
                ..Default::default()
            },
            StepDef {
                name: "s2".into(),
                kind: "HTTPStep".into(),
                config: Some(serde_json::json!({ "url": "x" })),
                ..Default::default()
            },
        ];
        assert!(validate_logic_sequences(&ok).is_ok());
        let bad = vec![StepDef {
            name: "s1".into(),
            kind: "SequenceStep".into(),
            config: Some(serde_json::json!({ "key": "a;b" })),
            ..Default::default()
        }];
        assert!(validate_logic_sequences(&bad).is_err());
    }

    fn lazy_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPool::connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("lazy pool")
    }
}
