// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
// SPDX-License-Identifier: Apache-2.0

//! Proxy-back logic for domain-specific steps.
//!
//! When the engine encounters a step kind that is not one of the 7 built-in
//! generic types, it proxy-calls the registering service's internal API.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::types::{ProxyBackRequest, ProxyBackResponse, StepHandlerProfile, StepResult};

/// In-memory registry of step handler profiles, keyed by domain.
/// Lookups fall back to the callback_config provided per-workflow if no
/// registered profile matches the domain.
#[derive(Clone, Default)]
/// The handlerregistry type.
pub struct HandlerRegistry {
    profiles: Arc<RwLock<HashMap<String, StepHandlerProfile>>>,
}

impl HandlerRegistry {
    /// Handle new.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register it.
    pub async fn register(&self, profile: StepHandlerProfile) {
        self.profiles
            .write()
            .await
            .insert(profile.domain.clone(), profile);
    }

    /// Resolve it.
    pub async fn resolve(&self, domain: &str) -> Option<StepHandlerProfile> {
        self.profiles.read().await.get(domain).cloned()
    }
}

/// Proxy-call the domain service's internal API to execute a domain step.
///
/// - the bearer is the engine's M2M token source
/// (`sentin8-flow-sys`, scope `sentin8:sys:steps:execute`) when configured; the
/// static profile `auth_token` is the dev-bootstrap fallback (scope-
/// verifying targets reject it).
/// Handle proxy back.
/// Execute a proxy-back step call. auth DESIGN §4.3f: the
/// `sentin8-flow-sys` CERTIFICATE is the identity - `http` IS the
/// cert-presenting mTLS transport (installed by `build_state` after
/// the workload certificate is ensured); the target service's TLS layer
/// authenticates the handshake. No bearer token exists on this path.
///
/// # Errors
/// Returns an error on transport failure or a non-success status.
pub async fn proxy_back(
    http: &sentin8::middleware::http_client::Sentin8HttpClient,
    profile: &StepHandlerProfile,
    req: ProxyBackRequest,
) -> Result<ProxyBackResponse, anyhow::Error> {
    let url = format!("{}{}/execute", profile.base_url, profile.internal_path);
    let resp = http.post(&url).json(&req).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("proxy-back HTTP {status}: {body}");
    }
    let pb: ProxyBackResponse = resp.json().await?;
    Ok(pb)
}

/// Convert a ProxyBackResponse to a StepResult.
/// Handle proxy back to result.
pub fn proxy_back_to_result(
    pb: ProxyBackResponse,
    step_name: &str,
    kind: &str,
    started: &str,
    ended: &str,
) -> StepResult {
    StepResult {
        step_name: step_name.into(),
        kind: kind.into(),
        status: pb.status,
        output: pb.output,
        error: pb.error,
        next_step: pb.next_step,
        started_at: started.into(),
        ended_at: ended.into(),
    }
}

#[cfg(test)]
mod tests {
    //! Pins the proxy-back contract: the mapping from an owner service's
    //! response onto a step result, and the registry that decides WHERE a step
    //! is sent. A wrong mapping here turns a domain failure into a success.

    use super::*;

    fn response(status: &str) -> ProxyBackResponse {
        ProxyBackResponse {
            status: status.into(),
            output: Some(serde_json::json!({"ok": true})),
            error: None,
            next_step: None,
        }
    }

    #[test]
    fn the_owner_response_maps_onto_the_step_result() {
        let mut pb = response("success");
        pb.next_step = Some("next".into());
        let r = proxy_back_to_result(pb, "step-a", "PeriodStep", "t0", "t1");
        assert_eq!(r.step_name, "step-a");
        assert_eq!(r.kind, "PeriodStep");
        assert_eq!(r.status, "success");
        assert_eq!(r.next_step.as_deref(), Some("next"));
        assert_eq!(r.started_at, "t0");
        assert_eq!(r.ended_at, "t1");
        assert!(r.output.is_some());
    }

    #[test]
    fn a_domain_failure_stays_a_failure() {
        // The single most important property: if this ever mapped to success,
        // a failed business step would let the workflow continue and the
        // damage would surface much later.
        let pb = ProxyBackResponse {
            status: "failed".into(),
            output: None,
            error: Some("insufficient funds".into()),
            next_step: None,
        };
        let r = proxy_back_to_result(pb, "s", "k", "t0", "t1");
        assert_eq!(r.status, "failed");
        assert_eq!(r.error.as_deref(), Some("insufficient funds"));
    }

    #[test]
    fn the_mapping_preserves_the_owner_output_verbatim() {
        // The owner's payload is what later steps read; re-shaping it here
        // would break every downstream `$.field` reference.
        let payload = serde_json::json!({"amount": 100, "nested": {"a": [1, 2]}});
        let pb = ProxyBackResponse {
            status: "success".into(),
            output: Some(payload.clone()),
            error: None,
            next_step: None,
        };
        let r = proxy_back_to_result(pb, "s", "k", "t0", "t1");
        assert_eq!(r.output, Some(payload));
    }

    #[tokio::test]
    async fn an_unregistered_domain_resolves_to_nothing() {
        // The engine falls back to the per-workflow callback config when this
        // returns None; returning a guess would call the wrong service.
        let registry = HandlerRegistry::new();
        assert!(registry.resolve("sentin8:sys").await.is_none());
    }

    #[tokio::test]
    async fn a_registered_domain_resolves_to_its_profile() {
        let registry = HandlerRegistry::new();
        registry
            .register(StepHandlerProfile {
                domain: "sentin8:sys".into(),
                base_url: "https://sys.test".into(),
                auth_token: String::new(),
                internal_path: "/v1/internal/steps".into(),
            })
            .await;
        let got = registry.resolve("sentin8:sys").await.expect("registered");
        assert_eq!(got.base_url, "https://sys.test");
    }

    #[tokio::test]
    async fn re_registering_a_domain_overwrites_it() {
        // A service that moves or rotates its endpoint must not leave the old
        // profile in place - the engine would keep calling the stale URL.
        let registry = HandlerRegistry::new();
        for url in ["https://old.test", "https://new.test"] {
            registry
                .register(StepHandlerProfile {
                    domain: "d".into(),
                    base_url: url.into(),
                    auth_token: String::new(),
                    internal_path: "/p".into(),
                })
                .await;
        }
        assert_eq!(
            registry.resolve("d").await.unwrap().base_url,
            "https://new.test"
        );
    }

    #[tokio::test]
    async fn domains_resolve_independently() {
        let registry = HandlerRegistry::new();
        for d in ["a", "b"] {
            registry
                .register(StepHandlerProfile {
                    domain: d.into(),
                    base_url: format!("https://{d}.test"),
                    auth_token: String::new(),
                    internal_path: "/p".into(),
                })
                .await;
        }
        assert_eq!(
            registry.resolve("a").await.unwrap().base_url,
            "https://a.test"
        );
        assert_eq!(
            registry.resolve("b").await.unwrap().base_url,
            "https://b.test"
        );
    }
}
