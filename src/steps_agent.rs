// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! The `agent_turn` step - agent composition inside a workflow (DESIGN.md §4.1).
//!
//! Multi-agent work inside the platform is a workflow, not a second execution
//! engine. A sub-agent invocation is one step kind:
//!
//! ```json
//! { "kind": "agent_turn", "agent_name": "researcher",
//!   "input": "$.task", "max_iterations": 6 }
//! ```
//!
//! ## Authority
//!
//! The turn runs under the WORKFLOW CALLER's authority, never flow's. Flow
//! exchanges the recorded `caller_sub` for a short-lived delegated token at
//! `POST /v1/internal/delegated/token`; the token names the user in `act.sub`,
//! so the sub-agent cannot exceed what that user could do, and a record it
//! creates belongs to the user rather than to a service.
//!
//! A workflow with no recorded caller cannot run an `agent_turn` step. That is
//! a failure, not a fallback to flow's own identity: silently running with the
//! service's authority is privilege elevation, and it would be invisible in the
//! audit trail.
//!
//! ## State mapping
//!
//! The step is the reason to compose rather than nest loops: Sentin8:AI owns
//! the pause, and this step reads its `stop_reason` to decide whether the
//! workflow continues, waits, or fails. Flow already owns waiting/resume, so
//! the sub-agent's `awaiting_approval` becomes a resumable workflow `waiting`
//! instead of a lost turn.

use crate::steps_generic::{now_iso, StepOutcome};
use crate::types::{StepContext, StepResult};
use serde::Deserialize;

/// Configuration of an `agent_turn` step.
#[derive(Debug, Deserialize)]
pub struct AgentTurnConfig {
    /// The agent to run. Required: a step with no agent has nothing to call.
    pub agent_name: String,
    /// The user turn text. Falls back to the workflow input when absent.
    #[serde(default)]
    pub input: Option<String>,
    /// Reuse a conversation instead of opening one per step, so a workflow
    /// that asks an agent several things keeps one transcript.
    #[serde(default)]
    pub conversation_id: Option<uuid::Uuid>,
    /// Iteration cap for this step. May LOWER the agent's own `max_turns`,
    /// never raise it: the agent policy remains the authority, and a step
    /// cannot grant itself a longer loop than the agent is allowed.
    #[serde(default)]
    pub max_iterations: Option<i32>,
    /// The scope the delegated token carries. Defaults to the action the AI
    /// turn endpoint gates on.
    #[serde(default)]
    pub scope: Option<String>,
}

/// The AI turn endpoint's authorization action - the scope a delegated token
/// must carry for `agent_turn` to be permitted.
pub const AGENT_RUN_SCOPE: &str = "sentin8:ai:agent:run";

/// What the step decided to do, after mapping the agent's stop reason.
#[derive(Debug, PartialEq, Eq)]
pub enum Disposition {
    /// The turn finished; continue the workflow.
    Advance,
    /// The turn needs a human; the workflow waits and stays resumable.
    Wait,
    /// The turn failed; the step fails with this reason.
    Fail(String),
}

/// Map an AI `stop_reason` onto what the workflow should do next.
///
/// A guard-tripped run (`max_turns`, `budget`) is a failure, not a completion:
/// reporting it as done would tell the workflow the sub-agent finished its
/// work when it ran out of room.
pub fn disposition_for(stop_reason: &str) -> Disposition {
    match stop_reason {
        "completed" => Disposition::Advance,
        "awaiting_approval" => Disposition::Wait,
        "cancelled" => Disposition::Fail("sub-agent turn was cancelled".into()),
        "max_turns" => Disposition::Fail(
            "sub-agent hit its iteration cap before finishing (raise the agent \
             policy's max_turns, not this step's)"
                .into(),
        ),
        "budget" => Disposition::Fail("sub-agent exhausted the env budget".into()),
        "error" => Disposition::Fail("sub-agent turn failed".into()),
        other => Disposition::Fail(format!("unknown sub-agent stop reason {other:?}")),
    }
}

/// The step's iteration cap, as it must be applied.
///
/// `Some` only when the step asked for one; the caller lowers the agent policy
/// with it. A step value above the policy's is clamped by the agent, which is
/// the authority - this function deliberately does not know the policy's value.
pub fn iteration_cap(config: &AgentTurnConfig) -> Option<i32> {
    config.max_iterations.filter(|n| *n > 0)
}

/// Parse the step config, refusing a missing agent name.
///
/// # Errors
/// The parse failure or the missing-agent message, for the step result.
pub fn parse_config(config: Option<&serde_json::Value>) -> Result<AgentTurnConfig, String> {
    let cfg: AgentTurnConfig = config
        .ok_or("agent_turn requires config")
        .and_then(|c| serde_json::from_value(c.clone()).map_err(|_| "invalid agent_turn config"))?;
    if cfg.agent_name.trim().is_empty() {
        return Err("agent_turn requires agent_name".into());
    }
    Ok(cfg)
}

/// Classify an `agent_turn` step.
pub fn is_agent_turn(kind: &str) -> bool {
    kind == "agent_turn" || kind == "AgentTurnStep"
}

/// A failure outcome for this step.
pub fn failure(sc: &StepContext, started: &str, reason: &str) -> StepOutcome {
    StepOutcome::Proceed(StepResult::failure(
        &sc.current_step,
        "agent_turn",
        started,
        &now_iso(),
        reason,
    ))
}

/// A waiting outcome, leaving the workflow resumable.
pub fn waiting(sc: &StepContext, started: &str) -> StepOutcome {
    StepOutcome::Waiting(
        StepResult::waiting(&sc.current_step, "agent_turn", started, &now_iso()),
        None,
    )
}

/// A success outcome carrying the assistant message.
pub fn success(sc: &StepContext, started: &str, message: serde_json::Value) -> StepOutcome {
    let mut result = StepResult::success(&sc.current_step, "agent_turn", started, &now_iso());
    result.output = Some(message);
    StepOutcome::Proceed(result)
}

/// Exchange the caller's credential for a delegated token (RFC 8693).
///
/// Flow does not mint or broker user credentials: a service able to name any
/// user would be impersonation-by-machine, and this platform gates
/// impersonation behind a human. Instead the CALLER's own token is exchanged
/// at the standard token endpoint, exactly as a client would. The result
/// names the caller as the acting user, so the sub-agent runs under their
/// authority and every record it creates belongs to them.
///
/// # Errors
/// The exchange failure, rendered for the step result.
pub async fn exchange_caller_token(
    auth_base_url: &str,
    caller_token: &str,
    scope: &str,
) -> Result<String, String> {
    let client = sentin8::middleware::http_client::Sentin8HttpClient::new();
    let resp = client
        .post(format!("{auth_base_url}/oauth/token"))
        .form(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", caller_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("scope", scope),
        ])
        .send()
        .await
        .map_err(|e| format!("token exchange failed: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("token exchange response unreadable: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "token exchange rejected ({status}): {}",
            body.get("error_description")
                .or_else(|| body.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("no reason given")
        ));
    }
    body.get("access_token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "token exchange returned no access_token".to_string())
}

/// Call one agent turn on Sentin8:AI with the caller's delegated token.
///
/// The conversation is opened or reused, then one turn is posted. Only the ids
/// and the text cross this boundary: AI owns the transcript, so a retried step
/// cannot fork history.
///
/// # Errors
/// The AI call failure, rendered for the step result.
pub async fn call_agent_turn(
    ai_base_url: &str,
    caller_token: &str,
    agent_name: &str,
    conversation_id: Option<uuid::Uuid>,
    text: &str,
    max_iterations: Option<i32>,
) -> Result<serde_json::Value, String> {
    let client = sentin8::middleware::http_client::Sentin8HttpClient::new();

    let conversation = match conversation_id {
        Some(id) => id,
        None => {
            let resp = client
                .post(format!("{ai_base_url}/v1/conversations"))
                .bearer_auth(caller_token)
                .json(&serde_json::json!({ "agent_name": agent_name }))
                .send()
                .await
                .map_err(|e| format!("conversation create failed: {e}"))?;
            let status = resp.status();
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("conversation create unreadable: {e}"))?;
            if !status.is_success() {
                return Err(format!(
                    "conversation create rejected ({status}): {}",
                    body.get("error").and_then(|v| v.as_str()).unwrap_or("")
                ));
            }
            body.get("id")
                .and_then(|v| v.as_str())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .ok_or_else(|| "conversation create returned no id".to_string())?
        }
    };

    let mut turn_body = serde_json::json!({
        "text": text,
        "conversation_id": conversation,
    });
    if let Some(cap) = max_iterations {
        turn_body["max_iterations"] = serde_json::json!(cap);
    }
    let resp = client
        .post(format!(
            "{ai_base_url}/v1/conversations/{conversation}/turns"
        ))
        .bearer_auth(caller_token)
        .json(&turn_body)
        .send()
        .await
        .map_err(|e| format!("agent turn failed: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("agent turn response unreadable: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "agent turn rejected ({status}): {}",
            body.get("error").and_then(|v| v.as_str()).unwrap_or("")
        ));
    }
    Ok(body)
}

/// Execute an `agent_turn` step.
///
/// Refuses to run without a caller credential. Falling back to flow's own
/// identity would be privilege elevation, and it would be invisible in the
/// audit trail - a silent failure of the invariant this step exists to keep.
pub async fn execute_agent_turn(
    sc: &StepContext,
    config: Option<&serde_json::Value>,
    caller_token: Option<&str>,
    caller_sub: Option<&str>,
    ai_base_url: &str,
    auth_base_url: &str,
) -> StepOutcome {
    let started = now_iso();
    let cfg = match parse_config(config) {
        Ok(c) => c,
        Err(e) => return failure(sc, &started, &e),
    };
    let Some(token) = caller_token.filter(|t| !t.is_empty()) else {
        return failure(
            sc,
            &started,
            "agent_turn needs the workflow caller's credential; this workflow \
             was created without one, and running as the flow service instead \
             would exceed the workflow's authority",
        );
    };
    if caller_sub.unwrap_or("").is_empty() {
        return failure(
            sc,
            &started,
            "agent_turn needs the workflow caller's subject for attribution",
        );
    }

    let scope = cfg.scope.as_deref().unwrap_or(AGENT_RUN_SCOPE);
    let delegated = match exchange_caller_token(auth_base_url, token, scope).await {
        Ok(t) => t,
        Err(e) => return failure(sc, &started, &e),
    };

    let text = match cfg.input.as_deref() {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => sc.input.to_string(),
    };

    let turn = match call_agent_turn(
        ai_base_url,
        &delegated,
        &cfg.agent_name,
        cfg.conversation_id,
        &text,
        iteration_cap(&cfg),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return failure(sc, &started, &e),
    };

    let stop = turn
        .get("stop_reason")
        .and_then(|v| v.as_str())
        .unwrap_or("error");
    match disposition_for(stop) {
        Disposition::Advance => match turn.get("assistant_message") {
            Some(m) => success(sc, &started, m.clone()),
            None => failure(sc, &started, "agent turn completed without a message"),
        },
        Disposition::Wait => waiting(sc, &started),
        Disposition::Fail(why) => failure(sc, &started, &why),
    }
}

#[cfg(test)]
mod tests {
    //! Pins the two things that make composition safe: a guard-tripped run is
    //! never reported as success, and a step cannot widen the agent's loop.

    use super::*;
    use crate::steps_generic::StepOutcome;
    use sentin8_flow_sdk::contracts::WorkflowState;

    #[test]
    fn a_completed_turn_advances() {
        assert_eq!(disposition_for("completed"), Disposition::Advance);
    }

    #[test]
    fn an_approval_pause_makes_the_workflow_wait_not_fail() {
        // This is the whole reason to compose instead of nesting loops: flow
        // already owns durable waiting, so the sub-agent's pause survives a
        // restart.
        assert_eq!(disposition_for("awaiting_approval"), Disposition::Wait);
    }

    #[test]
    fn guard_tripped_runs_are_failures_not_completions() {
        for reason in ["max_turns", "budget"] {
            match disposition_for(reason) {
                Disposition::Fail(_) => {}
                other => panic!("{reason} must fail, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_unknown_stop_reason_fails_rather_than_advancing() {
        // A new AI stop reason must not be silently treated as success.
        match disposition_for("something_new") {
            Disposition::Fail(m) => assert!(m.contains("something_new")),
            other => panic!("unknown reason must fail, got {other:?}"),
        }
    }

    #[test]
    fn cancellation_and_error_fail() {
        assert!(matches!(disposition_for("cancelled"), Disposition::Fail(_)));
        assert!(matches!(disposition_for("error"), Disposition::Fail(_)));
    }

    #[test]
    fn the_step_cap_may_lower_the_loop_but_never_means_raise() {
        // `iteration_cap` reports the step's request; AI clamps it against the
        // agent policy. What matters here is that a missing or nonsense value
        // is None rather than a default that could silently extend the loop.
        let mut cfg = AgentTurnConfig {
            agent_name: "a".into(),
            input: None,
            conversation_id: None,
            max_iterations: None,
            scope: None,
        };
        assert_eq!(iteration_cap(&cfg), None);
        cfg.max_iterations = Some(0);
        assert_eq!(iteration_cap(&cfg), None, "0 is not a cap");
        cfg.max_iterations = Some(-3);
        assert_eq!(iteration_cap(&cfg), None, "a negative cap is not a cap");
        cfg.max_iterations = Some(4);
        assert_eq!(iteration_cap(&cfg), Some(4));
    }

    #[test]
    fn a_missing_agent_name_is_refused() {
        let cfg = serde_json::json!({ "input": "hi" });
        assert!(parse_config(Some(&cfg)).is_err());
        let blank = serde_json::json!({ "agent_name": "   " });
        assert!(parse_config(Some(&blank)).is_err());
    }

    #[test]
    fn a_valid_config_parses() {
        let cfg = serde_json::json!({
            "agent_name": "researcher",
            "input": "find it",
            "max_iterations": 3,
        });
        let parsed = parse_config(Some(&cfg)).unwrap();
        assert_eq!(parsed.agent_name, "researcher");
        assert_eq!(parsed.input.as_deref(), Some("find it"));
        assert_eq!(iteration_cap(&parsed), Some(3));
    }

    #[test]
    fn the_step_kind_is_recognisable_in_both_spellings() {
        assert!(is_agent_turn("agent_turn"));
        assert!(is_agent_turn("AgentTurnStep"));
        assert!(!is_agent_turn("HTTPStep"));
    }

    #[test]
    fn outcomes_carry_the_step_name() {
        let sc = step_ctx();
        match failure(&sc, "t0", "boom") {
            StepOutcome::Proceed(r) => {
                assert_eq!(r.status, "failed");
                assert_eq!(r.error.as_deref(), Some("boom"));
                assert_eq!(r.step_name, "research");
            }
            _ => panic!("expected a proceed outcome"),
        }
        match waiting(&sc, "t0") {
            StepOutcome::Waiting(r, _) => assert_eq!(r.status, "waiting"),
            _ => panic!("expected a waiting outcome"),
        }
        match success(&sc, "t0", serde_json::json!({"text": "done"})) {
            StepOutcome::Proceed(r) => {
                assert_eq!(r.status, "success");
                assert!(r.output.is_some());
            }
            _ => panic!("expected a proceed outcome"),
        }
    }

    fn step_ctx() -> StepContext {
        StepContext {
            workflow_id: uuid::Uuid::nil(),
            env_id: uuid::Uuid::nil(),
            domain: "sentin8".into(),
            logic_id: "l".into(),
            state: WorkflowState::Processing,
            current_step: "research".into(),
            step_results: Vec::new(),
            input: serde_json::json!({}),
            output: serde_json::Value::Null,
            parameters: std::collections::HashMap::new(),
            user_data: serde_json::json!({}),
            step_index: 0,
            correlation_id: None,
        }
    }

    /// A context for building outcomes, reused by the guard tests.
    fn ctx_for(name: &str) -> StepContext {
        let mut c = step_ctx();
        c.current_step = name.to_string();
        c
    }

    #[tokio::test]
    async fn a_workflow_without_a_caller_credential_cannot_run_an_agent_turn() {
        // The invariant that makes this step safe: it never borrows flow's own
        // authority. Without a caller credential the correct behaviour is a
        // clear failure, not a fallback that would silently elevate the
        // sub-agent and leave no trace of having done so.
        let sc = ctx_for("research");
        let cfg = serde_json::json!({ "agent_name": "researcher" });
        let outcome = execute_agent_turn(
            &sc,
            Some(&cfg),
            None,
            Some("user-1"),
            "https://ai.invalid",
            "https://auth.invalid",
        )
        .await;
        match outcome {
            StepOutcome::Proceed(r) => {
                assert_eq!(r.status, "failed");
                let err = r.error.unwrap_or_default();
                assert!(
                    err.contains("credential"),
                    "the failure must name the missing credential, got: {err}"
                );
                assert!(
                    err.contains("authority"),
                    "the failure must explain the authority consequence, got: {err}"
                );
            }
            _ => panic!("a missing credential must not wait or advance"),
        }
    }

    #[tokio::test]
    async fn an_empty_credential_is_treated_as_absent() {
        let sc = ctx_for("research");
        let cfg = serde_json::json!({ "agent_name": "researcher" });
        match execute_agent_turn(
            &sc,
            Some(&cfg),
            Some(""),
            Some("user-1"),
            "https://ai.invalid",
            "https://auth.invalid",
        )
        .await
        {
            StepOutcome::Proceed(r) => assert_eq!(r.status, "failed"),
            _ => panic!("an empty credential is not a credential"),
        }
    }

    #[tokio::test]
    async fn a_missing_caller_subject_fails_before_any_network_call() {
        // Attribution matters as much as authority: a turn with no recorded
        // caller would create records nobody owns.
        let sc = ctx_for("research");
        let cfg = serde_json::json!({ "agent_name": "researcher" });
        match execute_agent_turn(
            &sc,
            Some(&cfg),
            Some("some-token"),
            None,
            "https://ai.invalid",
            "https://auth.invalid",
        )
        .await
        {
            StepOutcome::Proceed(r) => {
                assert_eq!(r.status, "failed");
                assert!(r.error.unwrap_or_default().contains("subject"));
            }
            _ => panic!("a missing subject must fail"),
        }
    }

    #[tokio::test]
    async fn a_missing_agent_name_fails_before_the_guards_above() {
        let sc = ctx_for("research");
        let cfg = serde_json::json!({ "input": "hi" });
        match execute_agent_turn(
            &sc,
            Some(&cfg),
            None,
            None,
            "https://ai.invalid",
            "https://auth.invalid",
        )
        .await
        {
            StepOutcome::Proceed(r) => {
                assert_eq!(r.status, "failed");
                let err = r.error.unwrap_or_default();
                // `parse_config` reports the missing field; either message
                // names the agent, which is what an operator needs.
                assert!(
                    err.contains("agent"),
                    "the failure must name the missing agent, got: {err}"
                );
            }
            _ => panic!("a missing agent must fail"),
        }
    }
}
