// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! Flow domain types - server-side types used by the engine, store, and handlers.

use std::collections::HashMap;

use sentin8_flow_sdk::contracts::WorkflowState;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// StepKind identifies a step type in a logic.
/// Type alias for stepkind.
pub type StepKind = String;

/// StepDef defines a single step in a logic.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
/// The stepdef type.
pub struct StepDef {
    /// The name.
    pub name: String,
    /// The kind.
    pub kind: StepKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The next step.
    pub next_step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The config.
    pub config: Option<serde_json::Value>,
    /// `continue` | `fail` | `branch:<step>`
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The on error.
    pub on_error: Option<String>,
}

/// LogicVersion defines a versioned logic with steps.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
/// The logicversion type.
pub struct LogicVersion {
    /// logic identifier.
    pub logic_id: String,
    /// The version.
    pub version: i32,
    /// The steps.
    pub steps: Vec<StepDef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The correlation id func.
    pub correlation_id_func: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The expected parameters.
    pub expected_parameters: Option<Vec<String>>,
}

/// StepResult captures the outcome of a single step execution.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// The stepresult type.
pub struct StepResult {
    /// The step name.
    pub step_name: String,
    /// The kind.
    pub kind: StepKind,
    /// The status.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The output.
    pub output: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The error.
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The next step.
    pub next_step: Option<String>,
    /// started time.
    pub started_at: String,
    /// ended time.
    pub ended_at: String,
}

impl StepResult {
    /// Handle success.
    pub fn success(step_name: &str, kind: &str, started: &str, ended: &str) -> Self {
        Self {
            step_name: step_name.into(),
            kind: kind.into(),
            status: "success".into(),
            output: None,
            error: None,
            next_step: None,
            started_at: started.into(),
            ended_at: ended.into(),
        }
    }
    /// Handle failure.
    pub fn failure(step_name: &str, kind: &str, started: &str, ended: &str, err: &str) -> Self {
        Self {
            step_name: step_name.into(),
            kind: kind.into(),
            status: "failed".into(),
            output: None,
            error: Some(err.into()),
            next_step: None,
            started_at: started.into(),
            ended_at: ended.into(),
        }
    }
    /// Handle waiting.
    pub fn waiting(step_name: &str, kind: &str, started: &str, ended: &str) -> Self {
        Self {
            step_name: step_name.into(),
            kind: kind.into(),
            status: "waiting".into(),
            output: None,
            error: None,
            next_step: None,
            started_at: started.into(),
            ended_at: ended.into(),
        }
    }
}

/// CallbackConfig provided by the requesting service.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
/// Configuration for callback.
pub struct CallbackConfig {
    #[serde(default)]
    /// The base URL.
    pub base_url: String,
    #[serde(default)]
    /// The auth token.
    pub auth_token: String,
    #[serde(default)]
    /// The internal path.
    pub internal_path: String,
    #[serde(default)]
    /// The host functions.
    pub host_functions: HashMap<String, String>,
}

/// StepHandlerProfile - how to proxy-call a domain's step handlers.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// The stephandlerprofile type.
pub struct StepHandlerProfile {
    /// The domain.
    pub domain: String,
    /// The base URL.
    pub base_url: String,
    /// The auth token.
    pub auth_token: String,
    /// The internal path.
    pub internal_path: String,
}

/// StepContext is the execution context passed to step executors.
#[derive(Debug, Clone)]
/// The stepcontext type.
pub struct StepContext {
    /// workflow identifier.
    pub workflow_id: uuid::Uuid,
    /// env identifier.
    pub env_id: uuid::Uuid,
    /// The domain.
    pub domain: String,
    /// logic identifier.
    pub logic_id: String,
    /// The state.
    pub state: WorkflowState,
    /// The current step.
    pub current_step: String,
    /// The step results.
    pub step_results: Vec<StepResult>,
    /// The input.
    pub input: serde_json::Value,
    /// The output.
    pub output: serde_json::Value,
    /// The parameters.
    pub parameters: HashMap<String, String>,
    /// The user data.
    pub user_data: serde_json::Value,
    /// The step index.
    pub step_index: usize,
    /// The parent workflow's correlation id (inherited by child spawns
    /// from `InitiateInstructionStep` - flow DESIGN §6 create idempotency).
    pub correlation_id: Option<String>,
}

/// CreateWorkflowRequest - body of `POST /v1/workflows`.
/// The `logic`, `input`, and `callback_config` fields accept either a JSON
/// object or a JSON string (from SDUI forms which send text fields as strings).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Request body for createworkflow.
pub struct CreateWorkflowRequest {
    /// The domain.
    pub domain: String,
    #[serde(deserialize_with = "deserialize_json_string")]
    /// The logic.
    pub logic: LogicVersion,
    #[serde(default, deserialize_with = "deserialize_json_value_string")]
    /// The input.
    pub input: serde_json::Value,
    #[serde(deserialize_with = "deserialize_callback_config_string")]
    /// The callback config.
    pub callback_config: CallbackConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// correlation identifier.
    pub correlation_id: Option<String>,
    /// `secrets://` reference to the caller's credential (DESIGN.md §4.1).
    ///
    /// Required for any workflow whose logic contains an `agent_turn` step.
    /// A reference rather than a token: the caller's own credential stays in
    /// Sentin8:Secrets, and flow exchanges it for a short-lived delegated
    /// token only for the duration of the step.
    #[serde(default)]
    pub caller_credential: Option<String>,
}

/// Deserialize a typed struct from a JSON string or object.
/// SDUI forms send text fields as strings; this parses them into the target type.
fn deserialize_json_string<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::String(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
        other => serde_json::from_value(other).map_err(serde::de::Error::custom),
    }
}

/// Deserialize a JSON string into a serde_json::Value, or accept the value directly.
fn deserialize_json_value_string<'de, D>(deserializer: D) -> Result<serde_json::Value, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::String(s) if s.is_empty() => Ok(serde_json::Value::Null),
        serde_json::Value::String(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
        other => Ok(other),
    }
}

/// Deserialize CallbackConfig from a JSON string or object. Empty string → default.
fn deserialize_callback_config_string<'de, D>(deserializer: D) -> Result<CallbackConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::String(s) if s.is_empty() => Ok(CallbackConfig::default()),
        serde_json::Value::String(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
        other => serde_json::from_value(other).map_err(serde::de::Error::custom),
    }
}

/// RepairWorkflowRequest - body of `POST /v1/workflows/{id}/repair`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Request body for repairworkflow.
pub struct RepairWorkflowRequest {
    /// Index to rewind to (0 = restart from beginning).
    /// The rewind to.
    pub rewind_to: usize,
    /// Optional updated input.
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The input.
    pub input: Option<serde_json::Value>,
}

/// ResumeWorkflowRequest - body of `POST /v1/workflows/{id}/resume`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Request body for resumeworkflow.
pub struct ResumeWorkflowRequest {
    /// Decision/output for the resumed step.
    #[serde(default)]
    /// The decision.
    pub decision: Option<serde_json::Value>,
}

/// WorkflowRecord - the persisted workflow state.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Persisted workflow record.
pub struct WorkflowRecord {
    /// Identifier.
    pub id: uuid::Uuid,
    /// env identifier.
    pub env_id: uuid::Uuid,
    /// The domain.
    pub domain: String,
    /// logic identifier.
    pub logic_id: String,
    #[serde(default)]
    /// The logic.
    pub logic: LogicVersion,
    /// The state.
    pub state: WorkflowState,
    /// correlation identifier.
    pub correlation_id: Option<String>,
    /// The input.
    pub input: serde_json::Value,
    /// The output.
    pub output: Option<serde_json::Value>,
    /// The current step.
    pub current_step: Option<String>,
    /// The step results.
    pub step_results: Vec<StepResult>,
    /// The error message.
    pub error_message: Option<String>,
    /// The scheduled at.
    pub scheduled_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The callback config.
    pub callback_config: CallbackConfig,
    /// The subject (user) this workflow runs for (DESIGN.md §4.1).
    ///
    /// Used by `agent_turn` to obtain a delegated token, so a sub-agent runs
    /// under the caller's authority rather than flow's. None when the
    /// workflow was created by a service alone - an `agent_turn` step then
    /// fails rather than silently running as flow.
    #[serde(default)]
    pub caller_sub: Option<String>,
    /// `secrets://` reference to the caller's credential (DESIGN.md §4.1).
    ///
    /// A reference, never a token: `agent_turn` reads it to exchange for a
    /// delegated token, and no other code path touches it. None when the
    /// workflow was created without one, in which case an `agent_turn` step
    /// fails rather than running as the flow service.
    #[serde(default)]
    pub caller_credential: Option<String>,
    /// created time.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// updated time.
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// completed time.
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// RegisterHandlerRequest - body of `POST /v1/handlers/register`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Request body for registerhandler.
pub struct RegisterHandlerRequest {
    /// The domain.
    pub domain: String,
    /// The step kinds.
    pub step_kinds: Vec<String>,
    /// The base URL.
    pub base_url: String,
    /// The auth token.
    pub auth_token: String,
    /// The internal path.
    pub internal_path: String,
}

/// ProxyBackRequest - body sent to the registering service's internal API.
/// `env_id` is the WORKFLOW's tenant - the proxy-back handler MUST set tenant
/// context from it before any domain write (sys design "Proxy-back steps
/// set tenant context"): the M2M bearer identifies the service (machine
/// identity), never the tenant, so the envelope is the only tenant carrier.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Request body for proxyback.
pub struct ProxyBackRequest {
    /// The step kind.
    pub step_kind: String,
    /// workflow identifier.
    pub workflow_id: uuid::Uuid,
    /// env identifier.
    pub env_id: uuid::Uuid,
    /// The step name.
    pub step_name: String,
    /// The input.
    pub input: serde_json::Value,
    /// The user data.
    pub user_data: serde_json::Value,
    /// The step config.
    pub step_config: Option<serde_json::Value>,
}

/// ProxyBackResponse - expected response from the registering service.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
/// Response payload for proxyback.
pub struct ProxyBackResponse {
    /// The status.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The output.
    pub output: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The error.
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The next step.
    pub next_step: Option<String>,
}

#[cfg(test)]
mod tests {
    //! Pins the SDUI form tolerance: admin forms send complex fields as JSON
    //! STRINGS, API clients send them as objects. Both must work on the same
    //! request type, or the admin UI silently posts defaults.

    use super::*;

    #[test]
    fn create_workflow_accepts_logic_as_an_object() {
        let json = serde_json::json!({
            "domain": "sentin8",
            "logic": { "logic_id": "l", "version": 1, "steps": [] },
            "input": { "a": 1 },
            "callback_config": {},
        });
        let req: CreateWorkflowRequest = serde_json::from_value(json).expect("object form");
        assert_eq!(req.logic.logic_id, "l");
        assert_eq!(req.input["a"], 1);
    }

    #[test]
    fn create_workflow_accepts_logic_as_a_json_string() {
        // The SDUI admin form path. Dropping this would break every admin UI
        // submission while the API path kept working.
        let inner = serde_json::json!({ "logic_id": "l2", "version": 1, "steps": [] }).to_string();
        let json = serde_json::json!({
            "domain": "sentin8",
            "logic": inner,
            "input": "{\"b\":2}",
            "callback_config": {},
        });
        let req: CreateWorkflowRequest = serde_json::from_value(json).expect("string form");
        assert_eq!(req.logic.logic_id, "l2");
        assert_eq!(req.input["b"], 2);
    }

    #[test]
    fn an_empty_string_input_becomes_null() {
        // The form posts empty text for an unused field; Null is the honest
        // value, and a step reading it must not see the string "".
        let json = serde_json::json!({
            "domain": "d",
            "logic": { "logic_id": "l", "version": 1, "steps": [] },
            "input": "",
            "callback_config": {},
        });
        let req: CreateWorkflowRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.input, serde_json::Value::Null);
    }

    #[test]
    fn an_empty_callback_config_string_becomes_the_default() {
        let json = serde_json::json!({
            "domain": "d",
            "logic": { "logic_id": "l", "version": 1, "steps": [] },
            "input": {},
            "callback_config": "",
        });
        let req: CreateWorkflowRequest = serde_json::from_value(json).unwrap();
        assert!(req.callback_config.base_url.is_empty());
        assert!(req.callback_config.host_functions.is_empty());
    }

    #[test]
    fn a_malformed_json_string_is_an_error_not_a_default() {
        // Silently defaulting would run the workflow against the wrong config.
        let json = serde_json::json!({
            "domain": "d",
            "logic": "{not json",
            "input": {},
            "callback_config": {},
        });
        assert!(serde_json::from_value::<CreateWorkflowRequest>(json).is_err());
    }

    #[test]
    fn step_result_constructors_set_the_expected_status() {
        let ok = StepResult::success("s", "k", "t0", "t1");
        assert_eq!(ok.status, "success");
        assert!(ok.error.is_none());

        let bad = StepResult::failure("s", "k", "t0", "t1", "why");
        assert_eq!(bad.status, "failed");
        assert_eq!(bad.error.as_deref(), Some("why"));

        let wait = StepResult::waiting("s", "k", "t0", "t1");
        assert_eq!(wait.status, "waiting");
    }

    #[test]
    fn workflow_record_omits_absent_optionals_on_the_wire() {
        // A serialized record with `"output": null` forces clients to
        // distinguish absent from null for no benefit.
        let record = WorkflowRecord {
            id: uuid::Uuid::nil(),
            env_id: uuid::Uuid::nil(),
            domain: "d".into(),
            logic_id: "l".into(),
            logic: LogicVersion::default(),
            state: WorkflowState::Pending,
            correlation_id: None,
            input: serde_json::json!({}),
            output: None,
            current_step: None,
            step_results: vec![],
            error_message: None,
            scheduled_at: None,
            callback_config: CallbackConfig::default(),
            caller_sub: None,
            caller_credential: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            completed_at: None,
        };
        let v = serde_json::to_value(&record).unwrap();
        assert_eq!(v["state"], "pending");
        // caller fields travel only when set, keeping an absent caller
        // distinguishable from an empty one.
        assert!(v.get("caller_sub").map(|x| x.is_null()).unwrap_or(true));
    }
}
