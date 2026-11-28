// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! Wire-level tests for `agent_turn` (DESIGN.md §4.1).
//!
//! `steps_agent`'s unit tests cover the pure decision logic. These drive the
//! two HTTP calls the step actually makes - the RFC 8693 exchange and the AI
//! turn - against local mock servers, so the request SHAPES are pinned. A
//! wrong form field or a missing bearer would otherwise only surface against a
//! live fleet, which is exactly where these were last found.
//!
//! Pattern: bind an ephemeral port, serve one request, assert on what arrived.

use sentin8_flow_server::steps_generic::StepOutcome;
use std::sync::{Arc, Mutex};

/// Spawn a one-shot HTTP server that records the request and replies with
/// `status` and `body`. Returns the base URL and a handle to the recording.
async fn one_shot(
    status: u16,
    body: &'static str,
) -> (
    String,
    Arc<Mutex<Option<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&seen);
    let handle = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut buf = vec![0u8; 16384];
        let mut req = String::new();
        // Read until headers are complete, then drain what the body says.
        loop {
            let n = match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            req.push_str(&String::from_utf8_lossy(&buf[..n]));
            if let Some(split) = req.find("\r\n\r\n") {
                let head = &req[..split];
                let want: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                if req.len() >= split + 4 + want {
                    break;
                }
            }
        }
        *slot.lock().unwrap() = Some(req);
        let resp = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    });
    (format!("http://{addr}"), seen, handle)
}

// ── RFC 8693 exchange ────────────────────────────────────────────────────

#[tokio::test]
async fn the_exchange_sends_rfc8693_form_parameters() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let (base, seen, handle) = one_shot(
        200,
        r#"{"access_token":"delegated-tok","token_type":"Bearer","expires_in":300}"#,
    )
    .await;

    let token =
        sentin8_flow_server::steps_agent::exchange_caller_token(&base, "caller-tok", "s:ai:x")
            .await
            .expect("exchange should succeed");
    assert_eq!(token, "delegated-tok");
    handle.await.ok();

    let req = seen.lock().unwrap().clone().expect("request recorded");
    let lower = req.to_lowercase();
    // The token endpoint and the grant type are the contract with auth; a typo
    // here is a silent 400 at runtime.
    assert!(req.starts_with("POST /oauth/token"), "path: {req}");
    assert!(
        lower.contains("grant_type=urn%3aietf%3aparams%3aoauth%3agrant-type%3atoken-exchange")
            || lower.contains("grant_type=urn:ietf:params:oauth:grant-type:token-exchange"),
        "grant_type must be the RFC 8693 URN, got: {req}"
    );
    assert!(
        lower.contains("subject_token=caller-tok"),
        "the caller's own credential is the subject token: {req}"
    );
    assert!(
        lower.contains("subject_token_type="),
        "subject_token_type is required by the grant: {req}"
    );
    assert!(
        lower.contains("requested_token_type="),
        "requested_token_type is required by the grant: {req}"
    );
    assert!(lower.contains("scope=s%3aai%3ax") || lower.contains("scope=s:ai:x"));
}

#[tokio::test]
async fn a_rejected_exchange_surfaces_the_server_reason() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let (base, _seen, handle) = one_shot(
        401,
        r#"{"error":"invalid_grant","error_description":"subject_token expired"}"#,
    )
    .await;

    let err = sentin8_flow_server::steps_agent::exchange_caller_token(&base, "stale", "s")
        .await
        .expect_err("a rejected exchange must be an error");
    handle.await.ok();

    // An operator needs the reason, not just "failed".
    assert!(err.contains("401"), "status must be reported: {err}");
    assert!(
        err.contains("subject_token expired"),
        "the server's reason must survive: {err}"
    );
}

#[tokio::test]
async fn an_exchange_without_an_access_token_is_an_error() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    // A 200 with no token would otherwise be treated as success and produce a
    // "Bearer " header - an empty credential that fails far from its cause.
    let (base, _seen, handle) = one_shot(200, r#"{"token_type":"Bearer"}"#).await;

    let err = sentin8_flow_server::steps_agent::exchange_caller_token(&base, "t", "s")
        .await
        .expect_err("a tokenless 200 must not be accepted");
    handle.await.ok();
    assert!(err.contains("access_token"), "err must name the gap: {err}");
}

// ── The AI turn calls ────────────────────────────────────────────────────

/// Serve a sequence of requests, replying with the matching bodies.
async fn sequence(
    replies: Vec<(u16, &'static str)>,
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let slot = Arc::clone(&seen);
    let handle = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (status, body) in replies {
            let (mut stream, _) = match listener.accept().await {
                Ok(s) => s,
                Err(_) => return,
            };
            let mut buf = vec![0u8; 16384];
            let mut req = String::new();
            loop {
                let n = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                req.push_str(&String::from_utf8_lossy(&buf[..n]));
                if let Some(split) = req.find("\r\n\r\n") {
                    let head = &req[..split];
                    let want: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if req.len() >= split + 4 + want {
                        break;
                    }
                }
            }
            slot.lock().unwrap().push(req);
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), seen, handle)
}

#[tokio::test]
async fn a_turn_opens_a_conversation_then_posts_to_that_conversation() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let conv_id = uuid::Uuid::new_v4();
    let created = format!(r#"{{"id":"{conv_id}"}}"#);
    let created: &'static str = Box::leak(created.into_boxed_str());
    let (base, seen, handle) = sequence(vec![
        (200, created),
        (
            200,
            r#"{"run_id":"r1","stop_reason":"completed","assistant_message":{"role":"assistant","content":"done"}}"#,
        ),
    ])
    .await;

    let out = sentin8_flow_server::steps_agent::call_agent_turn(
        &base,
        "delegated-tok",
        "researcher",
        None,
        "find it",
        Some(3),
    )
    .await
    .expect("turn should succeed");
    handle.await.ok();

    assert_eq!(
        out.get("stop_reason").and_then(|v| v.as_str()),
        Some("completed")
    );

    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "conversation then turn");
    assert!(
        reqs[0].starts_with("POST /v1/conversations "),
        "{}",
        reqs[0]
    );
    assert!(
        reqs[0].contains("researcher"),
        "the agent name must be in the create body: {}",
        reqs[0]
    );
    // The second call must target the conversation just created - using a
    // stale or absent id would open a second conversation and lose history.
    assert!(
        reqs[1].contains(&format!("/v1/conversations/{conv_id}/turns")),
        "the turn must target the created conversation: {}",
        reqs[1]
    );
    // The delegated token is what carries the caller's authority.
    for r in &reqs {
        assert!(
            r.to_lowercase()
                .contains("authorization: bearer delegated-tok"),
            "every AI call must carry the delegated token: {r}"
        );
    }
}

#[tokio::test]
async fn a_reused_conversation_skips_the_create_call() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let conv_id = uuid::Uuid::new_v4();
    let (base, seen, handle) = sequence(vec![(
        200,
        r#"{"run_id":"r2","stop_reason":"completed","assistant_message":{"content":"ok"}}"#,
    )])
    .await;

    sentin8_flow_server::steps_agent::call_agent_turn(
        &base,
        "tok",
        "researcher",
        Some(conv_id),
        "again",
        None,
    )
    .await
    .expect("turn should succeed");
    handle.await.ok();

    let reqs = seen.lock().unwrap().clone();
    assert_eq!(
        reqs.len(),
        1,
        "a supplied conversation must not be recreated"
    );
    assert!(reqs[0].contains(&conv_id.to_string()));
}

#[tokio::test]
async fn a_turn_carries_the_iteration_cap_only_when_asked() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let conv_id = uuid::Uuid::new_v4();
    let (base, seen, handle) = sequence(vec![(
        200,
        r#"{"stop_reason":"completed","assistant_message":{"content":"ok"}}"#,
    )])
    .await;
    sentin8_flow_server::steps_agent::call_agent_turn(
        &base,
        "tok",
        "a",
        Some(conv_id),
        "x",
        Some(2),
    )
    .await
    .unwrap();
    handle.await.ok();
    assert!(
        seen.lock().unwrap()[0].contains("max_iterations"),
        "the step's cap must reach the agent so it can lower the loop"
    );

    // And absent when not asked: sending a default would silently override the
    // agent policy's own max_turns.
    let conv2 = uuid::Uuid::new_v4();
    let (base2, seen2, handle2) = sequence(vec![(
        200,
        r#"{"stop_reason":"completed","assistant_message":{"content":"ok"}}"#,
    )])
    .await;
    sentin8_flow_server::steps_agent::call_agent_turn(&base2, "tok", "a", Some(conv2), "x", None)
        .await
        .unwrap();
    handle2.await.ok();
    assert!(
        !seen2.lock().unwrap()[0].contains("max_iterations"),
        "an unspecified cap must not be sent"
    );
}

#[tokio::test]
async fn an_ai_rejection_surfaces_its_reason() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let conv_id = uuid::Uuid::new_v4();
    let (base, _seen, handle) = sequence(vec![(
        422,
        r#"{"error":"input blocked by safety filter: pii"}"#,
    )])
    .await;

    let err = sentin8_flow_server::steps_agent::call_agent_turn(
        &base,
        "tok",
        "a",
        Some(conv_id),
        "text",
        None,
    )
    .await
    .expect_err("a rejected turn must be an error");
    handle.await.ok();
    assert!(
        err.contains("safety filter"),
        "the AI reason must survive to the step: {err}"
    );
}

#[tokio::test]
async fn a_failed_conversation_create_stops_before_the_turn() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    // Agent not found: there is nothing to post a turn to, and continuing
    // would produce a confusing second error.
    let (base, seen, handle) = sequence(vec![(404, r#"{"error":"agent 'nope' not found"}"#)]).await;

    let err =
        sentin8_flow_server::steps_agent::call_agent_turn(&base, "tok", "nope", None, "x", None)
            .await
            .expect_err("a failed create must be an error");
    handle.await.ok();
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "no turn should be attempted without a conversation"
    );
    assert!(err.contains("not found"), "reason must survive: {err}");
}

// ── The full step, end to end ────────────────────────────────────────────

/// Drive `execute_agent_turn` against mock auth + AI servers.
async fn run_step(
    auth_reply: (u16, &'static str),
    ai_replies: Vec<(u16, &'static str)>,
) -> (
    sentin8_flow_server::steps_generic::StepOutcome,
    Arc<Mutex<Vec<String>>>,
) {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let (auth_base, _auth_seen, auth_handle) = one_shot(auth_reply.0, auth_reply.1).await;
    let (ai_base, ai_seen, ai_handle) = sequence(ai_replies).await;

    let mut sc = step_ctx();
    sc.current_step = "research".into();
    sc.input = serde_json::json!("the input");

    let cfg = serde_json::json!({ "agent_name": "researcher" });
    let outcome = sentin8_flow_server::steps_agent::execute_agent_turn(
        &sc,
        Some(&cfg),
        Some("caller-token"),
        Some("user-1"),
        &ai_base,
        &auth_base,
    )
    .await;
    auth_handle.await.ok();
    ai_handle.await.ok();
    (outcome, ai_seen)
}

fn step_ctx() -> sentin8_flow_server::types::StepContext {
    sentin8_flow_server::types::StepContext {
        workflow_id: uuid::Uuid::nil(),
        env_id: uuid::Uuid::nil(),
        domain: "sentin8".into(),
        logic_id: "l".into(),
        state: sentin8_flow_sdk::contracts::WorkflowState::Processing,
        current_step: "s".into(),
        step_results: Vec::new(),
        input: serde_json::json!({}),
        output: serde_json::Value::Null,
        parameters: std::collections::HashMap::new(),
        user_data: serde_json::Value::Null,
        step_index: 0,
        correlation_id: None,
    }
}

#[tokio::test]
async fn a_completed_sub_agent_turn_advances_with_the_message() {
    let (outcome, seen) = run_step(
        (200, r#"{"access_token":"delegated","token_type":"Bearer","expires_in":300}"#),
        vec![
            (200, "{\"id\":\"11111111-1111-1111-1111-111111111111\"}"),
            (
                200,
                r#"{"stop_reason":"completed","assistant_message":{"role":"assistant","content":"the answer"}}"#,
            ),
        ],
    )
    .await;

    match outcome {
        StepOutcome::Proceed(r) => {
            assert_eq!(r.status, "success", "err: {:?}", r.error);
            let out = r.output.expect("the message is the step output");
            assert_eq!(out["content"], "the answer");
        }
        _ => panic!("a completed turn must advance the workflow"),
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn an_approval_pause_makes_the_workflow_wait() {
    // The whole reason to compose rather than nest loops: the sub-agent's
    // pause becomes a resumable workflow wait, not a lost turn.
    let (outcome, _seen) = run_step(
        (200, r#"{"access_token":"delegated","token_type":"Bearer"}"#),
        vec![
            (200, "{\"id\":\"22222222-2222-2222-2222-222222222222\"}"),
            (
                200,
                r#"{"stop_reason":"awaiting_approval","approval_id":"a1"}"#,
            ),
        ],
    )
    .await;

    match outcome {
        StepOutcome::Waiting(r, _) => assert_eq!(r.status, "waiting"),
        StepOutcome::Proceed(r) => panic!(
            "an approval pause must wait, not advance/fail: status={} err={:?}",
            r.status, r.error
        ),
    }
}

#[tokio::test]
async fn a_guard_tripped_sub_agent_turn_fails_the_step() {
    let (outcome, _seen) = run_step(
        (200, r#"{"access_token":"delegated","token_type":"Bearer"}"#),
        vec![
            (200, "{\"id\":\"33333333-3333-3333-3333-333333333333\"}"),
            (200, r#"{"stop_reason":"max_turns"}"#),
        ],
    )
    .await;

    match outcome {
        StepOutcome::Proceed(r) => {
            assert_eq!(r.status, "failed");
            let e = r.error.unwrap_or_default();
            assert!(
                e.contains("iteration cap"),
                "the reason must explain the cap: {e}"
            );
        }
        _ => panic!("a guard-tripped run must fail, not wait or advance"),
    }
}

#[tokio::test]
async fn a_failed_exchange_stops_the_step_before_any_ai_call() {
    let (outcome, seen) = run_step(
        (
            401,
            r#"{"error":"invalid_grant","error_description":"expired"}"#,
        ),
        vec![],
    )
    .await;

    match outcome {
        StepOutcome::Proceed(r) => assert_eq!(r.status, "failed"),
        _ => panic!("a failed exchange must fail the step"),
    }
    assert_eq!(
        seen.lock().unwrap().len(),
        0,
        "no AI call may happen without a delegated token"
    );
}

#[tokio::test]
async fn the_step_prefers_the_configured_scope_over_the_default() {
    sentin8::tls::crypto::sentin8_pq_provider()
        .install_default()
        .ok();
    let (auth_base, auth_seen, auth_handle) =
        one_shot(200, r#"{"access_token":"delegated","token_type":"Bearer"}"#).await;
    let (ai_base, _ai_seen, ai_handle) = sequence(vec![
        (200, "{\"id\":\"44444444-4444-4444-4444-444444444444\"}"),
        (
            200,
            r#"{"stop_reason":"completed","assistant_message":{"content":"ok"}}"#,
        ),
    ])
    .await;

    let mut sc = step_ctx();
    sc.current_step = "research".into();
    let cfg = serde_json::json!({
        "agent_name": "researcher",
        "scope": "sentin8:ai:custom:scope",
    });
    let _ = sentin8_flow_server::steps_agent::execute_agent_turn(
        &sc,
        Some(&cfg),
        Some("caller-token"),
        Some("user-1"),
        &ai_base,
        &auth_base,
    )
    .await;
    auth_handle.await.ok();
    ai_handle.await.ok();

    let req = auth_seen
        .lock()
        .unwrap()
        .clone()
        .expect("exchange happened");
    assert!(
        req.contains("sentin8%3Aai%3Acustom%3Ascope") || req.contains("sentin8:ai:custom:scope"),
        "the configured scope must reach the exchange: {req}"
    );
}
