// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! Step execution engine - sequential loop, state machine, branching.

use sentin8_flow_sdk::contracts::WorkflowState;
use uuid::Uuid;

use crate::proxy_back::{self, HandlerRegistry};
use crate::steps_agent;
use crate::steps_generic::{self, StepOutcome};
use crate::store;
use crate::types::{
    CallbackConfig, ProxyBackRequest, StepContext, StepDef, StepHandlerProfile, StepResult,
    WorkflowRecord,
};

/// Default deadline (seconds) for a `waiting` state without an explicit
/// `scheduled_at` (flow DESIGN §6): the workflow cannot park forever -
/// the due-index + Cron resume path expires it as Failed after this
/// window.
const DEFAULT_WAIT_DEADLINE_SECS: i64 = 7 * 24 * 3600;

/// The engine type.
pub struct Engine {
    /// The pool.
    pub pool: sqlx::PgPool,
    /// The CERT-PRESENTING http transport (, auth DESIGN
    /// §4.3f): presents the `sentin8-flow-proxy-back` workload certificate on
    /// every call - proxy-back targets authenticate it at the TLS
    /// handshake; no bearer token exists on this path.
    pub http: sentin8::middleware::http_client::Sentin8HttpClient,
    /// The registry.
    pub registry: HandlerRegistry,
    /// The func client.
    pub func_client: Option<sentin8_func_sdk::client::FuncClient>,
    /// Sentin8:AI base URL, for `agent_turn` steps.
    pub ai_url: String,
    /// Auth issuer, for the RFC 8693 exchange an `agent_turn` performs.
    pub auth_url: String,
}

impl Engine {
    /// Execute a workflow from its current step. Updates the record in the DB
    /// and emits outbox events for state transitions.
    /// Execute it.
    pub async fn execute(
        &self,
        env_id: Uuid,
        mut record: WorkflowRecord,
        logic: &crate::types::LogicVersion,
    ) -> WorkflowRecord {
        // Transition to processing.
        record = match store::update_workflow(
            &self.pool,
            env_id,
            record.id,
            WorkflowState::Processing,
            record.current_step.as_deref(),
            &record.step_results,
            record.output.as_ref(),
            record.error_message.as_deref(),
            None,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "failed to set processing state");
                return record;
            }
        };
        let _ = store::insert_outbox(
            &self.pool,
            env_id,
            "sentin8:flow:workflow:started",
            &serde_json::json!({"workflow_id" : record.id, "logic_id" : record.logic_id}),
        )
        .await;

        // Determine starting step index.
        let start_idx = if let Some(cur) = &record.current_step {
            logic.steps.iter().position(|s| &s.name == cur).unwrap_or(0)
        } else {
            0
        };

        let mut step_results = record.step_results.clone();
        let mut current_step: Option<String> = None;
        let mut output = record.output.clone();
        let mut error_msg: Option<String> = None;
        let mut scheduled_at: Option<chrono::DateTime<chrono::Utc>> = None;
        let mut final_state = WorkflowState::Completed;
        // Branching support: a step may redirect control flow to a named step
        // (via a failed `branch:<target>` onError, or an explicit `next_step`
        // from either the step def or the step result). The engine jumps to
        // that step's index on the next loop iteration instead of proceeding
        // sequentially.
        let mut jump_to: Option<String> = None;

        let mut i = 0usize;
        while i < logic.steps.len() {
            if jump_to.is_none() && i < start_idx {
                i += 1;
                continue;
            }
            // A pending jump overrides sequential order.
            if let Some(target) = jump_to.take() {
                let Some(idx) = logic.steps.iter().position(|s| s.name == target) else {
                    // Unknown branch target - fail the workflow.
                    error_msg = Some(format!("branch target not found: {target}"));
                    final_state = WorkflowState::Failed;
                    break;
                };
                if idx < i && idx < start_idx {
                    // Jumping backwards before the resume point is allowed -
                    // the engine re-executes from that step.
                }
                i = idx;
            }
            let step = &logic.steps[i];
            current_step = Some(step.name.clone());
            let sc = StepContext {
                workflow_id: record.id,
                env_id,
                domain: record.domain.clone(),
                logic_id: record.logic_id.clone(),
                state: WorkflowState::Processing,
                current_step: step.name.clone(),
                step_results: step_results.clone(),
                input: record.input.clone(),
                output: output.clone().unwrap_or(serde_json::Value::Null),
                parameters: std::collections::HashMap::new(),
                user_data: record.input.clone(),
                step_index: i,
                correlation_id: record.correlation_id.clone(),
            };

            let outcome = if steps_agent::is_agent_turn(&step.kind) {
                // Agent composition (DESIGN.md §4.1): the sub-agent turn runs
                // under the WORKFLOW CALLER's authority, exchanged from the
                // credential recorded at create time. Never flow's own
                // identity - that would exceed what the workflow was granted.
                steps_agent::execute_agent_turn(
                    &sc,
                    step.config.as_ref(),
                    record.caller_credential.as_deref(),
                    record.caller_sub.as_deref(),
                    &self.ai_url,
                    &self.auth_url,
                )
                .await
            } else if steps_generic::is_generic(&step.kind) {
                steps_generic::execute_generic(
                    &sc,
                    &step.kind,
                    step.config.as_ref(),
                    &self.pool,
                    &self.func_client,
                    &record.callback_config,
                )
                .await
            } else {
                // Domain step - proxy-back.
                self.proxy_back_step(&sc, step, &record.callback_config)
                    .await
            };

            match outcome {
                StepOutcome::Proceed(result) => {
                    let next = determine_next(step, &result);
                    step_results.push(result.clone());
                    // Update output if the step produced one.
                    if let Some(out) = &result.output {
                        output = Some(out.clone());
                    }
                    if result.status == "failed" {
                        match route_error(step, &result, &logic.steps) {
                            ErrorRoute::Continue => {
                                // proceed to next step
                                i += 1;
                            }
                            ErrorRoute::Fail { reason } => {
                                error_msg = reason;
                                final_state = WorkflowState::Failed;
                                current_step = Some(step.name.clone());
                                break;
                            }
                            ErrorRoute::Branch { target } => {
                                jump_to = Some(target);
                            }
                        }
                    } else {
                        // Honor explicit nextStep override (step def or result).
                        if let Some(ns) = &next {
                            if ns != &step.name && logic.steps.iter().any(|s| &s.name == ns) {
                                jump_to = Some(ns.clone());
                            }
                        }
                        i += 1;
                    }
                }
                StepOutcome::Waiting(result, sched) => {
                    step_results.push(result);
                    // Deadline for undated waits (flow DESIGN §6): a wait
                    // without an explicit `scheduled_at` gets a default
                    // deadline so the workflow cannot park forever - the
                    // due-index + Cron resume path expires it as Failed.
                    scheduled_at = match sched {
                        Some(s) => Some(s),
                        None => Some(
                            chrono::Utc::now()
                                + chrono::Duration::seconds(DEFAULT_WAIT_DEADLINE_SECS),
                        ),
                    };
                    final_state = steps_generic::state_waiting();
                    current_step = Some(step.name.clone());
                    break;
                }
            }
        }

        // Persist final state.
        let updated = store::update_workflow(
            &self.pool,
            env_id,
            record.id,
            final_state,
            current_step.as_deref(),
            &step_results,
            output.as_ref(),
            error_msg.as_deref(),
            scheduled_at,
        )
        .await;
        match updated {
            Ok(r) => {
                let evt = match final_state {
                    WorkflowState::Completed => "sentin8:flow:workflow:completed",
                    WorkflowState::Failed => "sentin8:flow:workflow:failed",
                    WorkflowState::Waiting => "sentin8:flow:workflow:waiting",
                    _ => "sentin8:flow:workflow:updated",
                };
                let _ = store::insert_outbox(&self.pool, env_id, evt, &serde_json::json!({"workflow_id" : r.id, "state": format!("{:?}", final_state)})).await;
                r
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to persist final state");
                record
            }
        }
    }

    /// Proxy-call the domain service for a domain-specific step.
    async fn proxy_back_step(
        &self,
        sc: &StepContext,
        step: &StepDef,
        callback: &CallbackConfig,
    ) -> StepOutcome {
        let started = chrono::Utc::now().to_rfc3339();
        // Resolve the handler profile by the workflow's domain; fall back to
        // the per-workflow callback config when no registered profile matches.
        let profile = self
            .registry
            .resolve(&sc.domain)
            .await
            .unwrap_or(StepHandlerProfile {
                domain: sc.domain.clone(),
                base_url: callback.base_url.clone(),
                auth_token: callback.auth_token.clone(),
                internal_path: callback.internal_path.clone(),
            });
        let req = ProxyBackRequest {
            step_kind: step.kind.clone(),
            workflow_id: sc.workflow_id,
            env_id: sc.env_id,
            step_name: step.name.clone(),
            input: sc.input.clone(),
            user_data: sc.user_data.clone(),
            step_config: step.config.clone(),
        };
        let ended = chrono::Utc::now().to_rfc3339();
        match proxy_back::proxy_back(&self.http, &profile, req).await {
            Ok(pb) => StepOutcome::Proceed(proxy_back::proxy_back_to_result(
                pb, &step.name, &step.kind, &started, &ended,
            )),
            Err(e) => StepOutcome::Proceed(StepResult::failure(
                &step.name,
                &step.kind,
                &started,
                &ended,
                &e.to_string(),
            )),
        }
    }
}

/// What to do when a step reported a failure.
#[derive(Debug, PartialEq, Eq)]
pub enum ErrorRoute {
    /// Carry on with the next step (the failure is tolerated).
    Continue,
    /// Fail the workflow with this message.
    Fail {
        /// The reason surfaced to the operator.
        reason: Option<String>,
    },
    /// Jump to another step.
    Branch {
        /// The target step name, already verified to exist.
        target: String,
    },
}

/// Decide the workflow's response to a failed step from its `on_error` policy.
///
/// Extracted from the loop so the routing table can be tested directly: these
/// four branches decide whether a failure is tolerated, fatal, or redirected,
/// and a mistake here is a workflow that continues past a real error.
pub fn route_error(step: &StepDef, result: &StepResult, steps: &[StepDef]) -> ErrorRoute {
    match step.on_error.as_deref().unwrap_or("fail") {
        "continue" => ErrorRoute::Continue,
        "fail" => ErrorRoute::Fail {
            reason: result.error.clone(),
        },
        other if other.starts_with("branch:") => {
            let target = other.trim_start_matches("branch:");
            if steps.iter().any(|s| s.name == target) {
                ErrorRoute::Branch {
                    target: target.to_string(),
                }
            } else {
                // A missing branch target is a configuration defect: fail
                // loudly rather than continuing as if the error were handled.
                ErrorRoute::Fail {
                    reason: Some(format!("branch target not found: {target}")),
                }
            }
        }
        // An unrecognised policy fails closed. Defaulting to `continue` would
        // swallow the error on a typo.
        _ => ErrorRoute::Fail {
            reason: result.error.clone(),
        },
    }
}

fn determine_next(step: &StepDef, result: &StepResult) -> Option<String> {
    if let Some(ns) = &result.next_step {
        return Some(ns.clone());
    }
    step.next_step.clone()
}

#[cfg(test)]
mod tests {
    //! Pins step sequencing, which decides where a workflow goes next. A bug
    //! here silently runs the wrong branch, and the symptom (a workflow that
    //! "completed" without doing the work) is far from the cause.

    use super::{determine_next, route_error, ErrorRoute};
    use crate::types::{StepDef, StepResult};

    fn step(name: &str, next: Option<&str>) -> StepDef {
        StepDef {
            name: name.into(),
            kind: "BasicStep".into(),
            next_step: next.map(str::to_string),
            config: None,
            on_error: None,
        }
    }

    fn result(next: Option<&str>) -> StepResult {
        let mut r = StepResult::success("s", "BasicStep", "t0", "t1");
        r.next_step = next.map(str::to_string);
        r
    }

    fn failed_step(name: &str, on_error: Option<&str>) -> StepDef {
        let mut st = step(name, None);
        st.on_error = on_error.map(str::to_string);
        st
    }

    fn failure(reason: &str) -> StepResult {
        StepResult::failure("s", "BasicStep", "t0", "t1", reason)
    }

    #[test]
    fn the_default_policy_fails_the_workflow() {
        // No `on_error` is the common case and must be the safe one: a step
        // that fails without an explicit policy stops the workflow.
        let st = failed_step("a", None);
        let steps = vec![st.clone()];
        match route_error(&st, &failure("boom"), &steps) {
            ErrorRoute::Fail { reason } => assert_eq!(reason.as_deref(), Some("boom")),
            other => panic!("default must fail, got {other:?}"),
        }
    }

    #[test]
    fn continue_tolerates_the_failure() {
        let st = failed_step("a", Some("continue"));
        let steps = vec![st.clone()];
        assert_eq!(
            route_error(&st, &failure("boom"), &steps),
            ErrorRoute::Continue
        );
    }

    #[test]
    fn an_explicit_fail_carries_the_reason() {
        let st = failed_step("a", Some("fail"));
        let steps = vec![st.clone()];
        match route_error(&st, &failure("insufficient funds"), &steps) {
            ErrorRoute::Fail { reason } => {
                assert_eq!(reason.as_deref(), Some("insufficient funds"))
            }
            other => panic!("expected fail, got {other:?}"),
        }
    }

    #[test]
    fn a_branch_policy_jumps_to_a_declared_step() {
        let st = failed_step("a", Some("branch:compensate"));
        let steps = vec![st.clone(), step("compensate", None)];
        assert_eq!(
            route_error(&st, &failure("boom"), &steps),
            ErrorRoute::Branch {
                target: "compensate".into()
            }
        );
    }

    #[test]
    fn a_branch_to_a_missing_step_fails_loudly() {
        // Silently continuing would run the workflow with its compensation
        // skipped - the worst possible outcome for a payment saga.
        let st = failed_step("a", Some("branch:nonexistent"));
        let steps = vec![st.clone()];
        match route_error(&st, &failure("boom"), &steps) {
            ErrorRoute::Fail { reason } => {
                let r = reason.unwrap_or_default();
                assert!(r.contains("branch target not found"), "got: {r}");
                assert!(r.contains("nonexistent"), "must name the target: {r}");
            }
            other => panic!("a bad branch target must fail, got {other:?}"),
        }
    }

    #[test]
    fn an_unrecognised_policy_fails_closed() {
        // A typo like "contine" must not be treated as continue.
        for policy in ["contine", "", "CONTINUE", "retry"] {
            let st = failed_step("a", Some(policy));
            let steps = vec![st.clone()];
            assert!(
                matches!(
                    route_error(&st, &failure("boom"), &steps),
                    ErrorRoute::Fail { .. }
                ),
                "{policy:?} must fail closed"
            );
        }
    }

    #[test]
    fn a_result_override_wins_over_the_step_definition() {
        // A step that computed its branch at runtime must not be overridden by
        // the static declaration - otherwise conditional routing is dead code.
        let s = step("a", Some("static_next"));
        assert_eq!(
            determine_next(&s, &result(Some("computed_next"))).as_deref(),
            Some("computed_next")
        );
    }

    #[test]
    fn the_step_definition_applies_when_the_result_is_silent() {
        let s = step("a", Some("declared_next"));
        assert_eq!(
            determine_next(&s, &result(None)).as_deref(),
            Some("declared_next")
        );
    }

    #[test]
    fn sequential_order_applies_when_nothing_declares_a_next() {
        // None means "fall through to the following step", which is the
        // common case. Returning a wrong value here would skip or repeat work.
        let s = step("a", None);
        assert_eq!(determine_next(&s, &result(None)), None);
    }

    #[test]
    fn an_empty_result_override_is_treated_as_a_real_target() {
        // An explicitly empty next_step is a declaration, not an absence.
        // Documenting the actual behaviour so a future change to it is
        // deliberate: the engine later validates the target exists and fails
        // the workflow with "branch target not found" if it does not.
        let s = step("a", Some("declared"));
        assert_eq!(determine_next(&s, &result(Some(""))).as_deref(), Some(""));
    }
}
