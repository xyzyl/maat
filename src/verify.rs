use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::anchor::Anchor;
use crate::delegation::Delegation;
use crate::receipt::Receipt;
use crate::revocation::Revocation;
use crate::scope::{scope_contained, scope_permits};
use crate::types::*;

/// An action request bundle submitted to an executing system.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRequest {
    pub delegation: Delegation,
    pub delegation_chain: Vec<Delegation>,
    pub anchor: Anchor,
    pub action_scope: String,
    pub domain: Option<String>,
    pub value_claim: Option<ValueClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_value: Option<Vec<u8>>,
}

// ─── Pluggable enforcement traits (0.4.0) ──────────────────────────────────
//
// The protocol library declares the predicates verification depends on as
// traits. Production verifiers (the gateway) supply distributed/durable
// implementations backed by Redis + Postgres. Single-instance/test use can
// use the bundled in-memory implementations on `VerificationContext`.

/// Replay protection: records seen (delegation_nonce, anchor_nonce) pairs.
pub trait ReplayStore {
    /// Mark this nonce pair as seen with the given expiry (Unix seconds).
    /// Returns Ok(true) if newly inserted, Ok(false) if already present
    /// (replay attempt). Errors are propagated as MaatError::Crypto with
    /// the storage detail.
    fn check_and_record(
        &mut self,
        nonce_pair: ([u8; 16], [u8; 16]),
        expiry: u64,
    ) -> Result<bool>;
}

/// Rate counter: records action invocations against a delegation.
pub trait RateStore {
    /// Check whether one more invocation against `delegation_id` would
    /// stay within `max` invocations per `period_seconds`. If yes,
    /// record this invocation and return Ok(true). If no, return
    /// Ok(false) without recording. Errors propagate as MaatError::Crypto.
    fn check_and_record(
        &mut self,
        delegation_id: &ObjectId,
        max: u32,
        period_seconds: u64,
        now: u64,
    ) -> Result<bool>;
}

/// Context passed to custom-constraint evaluators.
pub struct CustomConstraintContext<'a> {
    pub delegation: &'a Delegation,
    pub action_scope: &'a str,
    pub domain: Option<&'a str>,
    pub value_claim: Option<&'a ValueClaim>,
    pub action_value: Option<&'a [u8]>,
}

/// Evaluator for `Constraint::Custom { type_uri, value }`. Verifiers
/// MUST fail closed on unknown type URIs per spec.
pub trait CustomConstraintEvaluator {
    /// Evaluate. Return Ok(()) to permit, Err(MaatError::ConstraintViolated)
    /// to reject. Unknown type URIs must Err.
    fn evaluate(
        &self,
        type_uri: &str,
        value: &[u8],
        ctx: &CustomConstraintContext,
    ) -> Result<()>;
}

/// Evaluator for `Constraint::RequireHumanConfirm`. The protocol
/// fails closed by default; verifiers that have an out-of-band signal
/// channel (e.g., a "pending approvals" dashboard) plug a real
/// evaluator that consults their state.
pub trait HumanConfirmEvaluator {
    /// Evaluate. Return Ok(()) to permit, Err(MaatError::ConstraintViolated)
    /// to reject. Default evaluators must fail closed.
    fn evaluate(
        &self,
        threshold: &str,
        ctx: &CustomConstraintContext,
    ) -> Result<()>;
}

// ─── Default (fail-closed / in-memory) impls ───────────────────────────────

/// Default evaluator that always rejects. Use this when no custom
/// constraints are registered.
pub struct FailClosedCustomEvaluator;

impl CustomConstraintEvaluator for FailClosedCustomEvaluator {
    fn evaluate(
        &self,
        type_uri: &str,
        _value: &[u8],
        _ctx: &CustomConstraintContext,
    ) -> Result<()> {
        Err(MaatError::ConstraintViolated(format!(
            "custom constraint '{}' has no registered evaluator — fail closed",
            type_uri
        )))
    }
}

/// Default evaluator that always rejects. Use when no out-of-band human
/// confirmation channel is available.
pub struct FailClosedHumanConfirm;

impl HumanConfirmEvaluator for FailClosedHumanConfirm {
    fn evaluate(
        &self,
        _threshold: &str,
        _ctx: &CustomConstraintContext,
    ) -> Result<()> {
        Err(MaatError::ConstraintViolated(
            "require_human_confirm has no registered evaluator — fail closed".into(),
        ))
    }
}

// ─── VerificationContext: bundles in-memory implementations ────────────────

pub struct VerificationContext {
    pub revoked: HashSet<ObjectId>,
    pub seen_nonces: HashMap<([u8; 16], [u8; 16]), u64>,
    pub rate_counters: HashMap<ObjectId, Vec<u64>>,
}

impl VerificationContext {
    pub fn new() -> Self {
        VerificationContext {
            revoked: HashSet::new(),
            seen_nonces: HashMap::new(),
            rate_counters: HashMap::new(),
        }
    }

    pub fn revoke_by_id(&mut self, id: ObjectId) {
        self.revoked.insert(id);
    }

    pub fn revoke(
        &mut self,
        revocation: &Revocation,
        delegation_principal: &PublicKey,
    ) -> Result<()> {
        revocation.verify_signature()?;
        if revocation.principal != *delegation_principal {
            return Err(MaatError::RevocationPrincipalMismatch);
        }
        self.revoked.insert(revocation.delegation_id.clone());
        Ok(())
    }

    pub fn is_revoked(&self, id: &ObjectId) -> bool {
        self.revoked.contains(id)
    }

    pub fn prune_expired_nonces(&mut self, current_time: u64) {
        self.seen_nonces.retain(|_, expiry| *expiry >= current_time);
    }

    /// Backward-compatible single-instance verifier. Delegates to
    /// `verify_action_request_with` using the context's internal state
    /// plus fail-closed default evaluators for Custom and HumanConfirm.
    pub fn verify_action_request(
        &mut self,
        req: &ActionRequest,
        current_time: u64,
    ) -> Result<()> {
        self.prune_expired_nonces(current_time);

        // Snapshot revocations into a sync closure.
        let revoked_snapshot = self.revoked.clone();
        let is_revoked = move |id: &ObjectId| revoked_snapshot.contains(id);

        // In-place adapters over self's HashMaps.
        let mut replay = InMemoryReplay {
            seen: &mut self.seen_nonces,
        };
        let mut rate = InMemoryRate {
            counters: &mut self.rate_counters,
        };

        verify_action_request_with(
            req,
            current_time,
            &is_revoked,
            &mut replay,
            &mut rate,
            &FailClosedCustomEvaluator,
            &FailClosedHumanConfirm,
        )
    }

    pub fn verify_receipt(&self, receipt: &Receipt) -> Result<()> {
        receipt.verify_signature()
    }

    pub fn verify_receipt_for_delegation(
        &self,
        receipt: &Receipt,
        delegation_chain: &[Delegation],
    ) -> Result<()> {
        receipt.verify_signature()?;
        for d in delegation_chain {
            if receipt.executor == d.agent {
                return Err(MaatError::SelfAttestation);
            }
        }
        Ok(())
    }
}

impl Default for VerificationContext {
    fn default() -> Self {
        Self::new()
    }
}

// ─── In-memory adapters ────────────────────────────────────────────────────

struct InMemoryReplay<'a> {
    seen: &'a mut HashMap<([u8; 16], [u8; 16]), u64>,
}

impl<'a> ReplayStore for InMemoryReplay<'a> {
    fn check_and_record(
        &mut self,
        nonce_pair: ([u8; 16], [u8; 16]),
        expiry: u64,
    ) -> Result<bool> {
        if self.seen.contains_key(&nonce_pair) {
            return Ok(false);
        }
        self.seen.insert(nonce_pair, expiry);
        Ok(true)
    }
}

struct InMemoryRate<'a> {
    counters: &'a mut HashMap<ObjectId, Vec<u64>>,
}

impl<'a> RateStore for InMemoryRate<'a> {
    fn check_and_record(
        &mut self,
        delegation_id: &ObjectId,
        max: u32,
        period_seconds: u64,
        now: u64,
    ) -> Result<bool> {
        let counter = self.counters.entry(delegation_id.clone()).or_default();
        let window_start = now.saturating_sub(period_seconds);
        counter.retain(|ts| *ts >= window_start);
        if counter.len() >= max as usize {
            return Ok(false);
        }
        counter.push(now);
        Ok(true)
    }
}

// ─── The free verifier function — the new spine of the protocol library ───

/// Verify an ActionRequest with pluggable enforcement.
///
/// All stateful predicates are externalized:
/// - `is_revoked` — consulted for EVERY delegation in the chain (not just leaf).
///   Fixes the chain-revocation propagation bug that existed in earlier
///   verifiers where parent revocations were silently ignored.
/// - `replay` — atomic check-and-record on (delegation_nonce, anchor_nonce).
/// - `rate` — sliding-window invocation counter per delegation.
/// - `custom_evaluator` — for Constraint::Custom variants.
/// - `human_confirm_evaluator` — for Constraint::RequireHumanConfirm.
///
/// Returns Ok(()) on success. On failure returns the specific MaatError
/// variant for the failed check, enabling the caller to distinguish
/// (e.g., for failure-receipt emission).
pub fn verify_action_request_with(
    req: &ActionRequest,
    current_time: u64,
    is_revoked: &dyn Fn(&ObjectId) -> bool,
    replay: &mut dyn ReplayStore,
    rate: &mut dyn RateStore,
    custom_evaluator: &dyn CustomConstraintEvaluator,
    human_confirm_evaluator: &dyn HumanConfirmEvaluator,
) -> Result<()> {
    // 1. Full delegation chain verification — every delegation, including
    //    revocation status. The is_revoked closure receives every ID,
    //    closing the chain-revocation propagation gap.
    req.delegation.verify(current_time, is_revoked)?;
    for d in &req.delegation_chain {
        d.verify(current_time, is_revoked)?;
    }

    // Scope attenuation between consecutive chain members.
    for pair in req.delegation_chain.windows(2) {
        let parent = &pair[0];
        let child = &pair[1];
        if child.principal != parent.agent {
            return Err(MaatError::ChainMismatch);
        }
        if !scope_contained(&child.scope, &parent.scope) {
            return Err(MaatError::ScopeNotContained);
        }
    }

    // 2. Anchor.
    req.anchor.verify_signature()?;
    if req.anchor.agent != req.delegation.agent {
        return Err(MaatError::AnchorAgentMismatch);
    }
    if req.anchor.delegation_id != req.delegation.id {
        return Err(MaatError::AnchorDelegationNotFound);
    }
    if req.anchor.created_at > current_time {
        return Err(MaatError::AnchorInFuture);
    }
    if !req.anchor.is_fresh_at(current_time) {
        return Err(MaatError::AnchorTooStale);
    }

    // 3. Constraints.
    let ctx = CustomConstraintContext {
        delegation: &req.delegation,
        action_scope: &req.action_scope,
        domain: req.domain.as_deref(),
        value_claim: req.value_claim.as_ref(),
        action_value: req.action_value.as_deref(),
    };

    for c in &req.delegation.constraints {
        match c {
            Constraint::RequireAnchorFreshness { max_age_seconds } => {
                if req.anchor.max_staleness > *max_age_seconds {
                    return Err(MaatError::AnchorFreshnessExceedsConstraint);
                }
            }
            Constraint::DomainAllow { domains } => match &req.domain {
                Some(domain) => {
                    if !domains.iter().any(|d| d == domain) {
                        return Err(MaatError::ConstraintViolated(format!(
                            "domain '{}' not in allow list",
                            domain
                        )));
                    }
                }
                None => {
                    return Err(MaatError::ConstraintViolated(
                        "domain_allow constraint present but no domain provided in request".into(),
                    ));
                }
            },
            Constraint::DomainDeny { domains } => match &req.domain {
                Some(domain) => {
                    if domains.iter().any(|d| d == domain) {
                        return Err(MaatError::ConstraintViolated(format!(
                            "domain '{}' is denied",
                            domain
                        )));
                    }
                }
                None => {
                    return Err(MaatError::ConstraintViolated(
                        "domain_deny constraint present but no domain provided in request".into(),
                    ));
                }
            },
            Constraint::MaxRate {
                count,
                period_seconds,
            } => {
                let within = rate.check_and_record(
                    &req.delegation.id,
                    *count,
                    *period_seconds,
                    current_time,
                )?;
                if !within {
                    return Err(MaatError::ConstraintViolated(format!(
                        "max_rate exceeded: limit {} per {}s",
                        count, period_seconds
                    )));
                }
            }
            Constraint::RequireHumanConfirm { threshold } => {
                human_confirm_evaluator.evaluate(threshold, &ctx)?;
            }
            Constraint::Custom { type_uri, value } => {
                custom_evaluator.evaluate(type_uri, value, &ctx)?;
            }
            Constraint::MaxValue {
                currency,
                amount,
                decimals,
            } => match &req.value_claim {
                Some(claim) => {
                    if claim.currency != *currency {
                        return Err(MaatError::ConstraintViolated(format!(
                            "max_value currency mismatch: claim '{}' vs constraint '{}'",
                            claim.currency, currency
                        )));
                    }
                    if claim.decimals != *decimals {
                        return Err(MaatError::ConstraintViolated(format!(
                            "max_value decimals mismatch: claim {} vs constraint {}",
                            claim.decimals, decimals
                        )));
                    }
                    if claim.amount > *amount {
                        return Err(MaatError::ConstraintViolated(format!(
                            "max_value exceeded: claim {} > constraint {} ({}, decimals {})",
                            claim.amount, amount, currency, decimals
                        )));
                    }
                }
                None => {
                    return Err(MaatError::ConstraintViolated(
                        "max_value constraint present but no value_claim provided in request"
                            .into(),
                    ));
                }
            },
        }
    }

    // 4. Action scope.
    if !scope_permits(&req.delegation.scope, &req.action_scope) {
        return Err(MaatError::ActionScopeNotContained);
    }

    // 5. Replay (last, so failed verifications don't burn nonce slots).
    let nonce_pair = (req.delegation.nonce.0, req.anchor.nonce.0);
    let newly_recorded = replay.check_and_record(nonce_pair, req.delegation.not_after)?;
    if !newly_recorded {
        return Err(MaatError::ReplayDetected);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::ScopeExpr;
    use crate::Keypair;

    #[test]
    fn chain_revocation_now_detected_at_any_depth() {
        // Setup: root → parent → child. Revoke parent. Verify child.
        let principal = Keypair::generate();
        let agent_a = Keypair::generate();
        let agent_b = Keypair::generate();

        let t = 1_000_000;
        let root = Delegation::builder(
            agent_a.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t)
        .not_after(t + 3600)
        .max_depth(3)
        .build(&principal)
        .unwrap();

        let child = Delegation::builder(
            agent_b.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t)
        .not_after(t + 3600)
        .parent(root.id.clone(), vec![root.clone()])
        .build(&agent_a)
        .unwrap();

        let anchor = Anchor::builder(child.id.clone())
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .created_at(t)
            .build(&agent_b)
            .unwrap();

        let req = ActionRequest {
            delegation: child.clone(),
            delegation_chain: vec![root.clone(), child.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        // ROOT (parent) is revoked, not child. Pre-0.4.0 this was missed.
        let revoked: HashSet<ObjectId> = [root.id.clone()].into_iter().collect();
        let is_revoked = |id: &ObjectId| revoked.contains(id);
        let mut replay_state: HashMap<_, _> = HashMap::new();
        let mut rate_state: HashMap<_, _> = HashMap::new();
        let mut replay = InMemoryReplay {
            seen: &mut replay_state,
        };
        let mut rate = InMemoryRate {
            counters: &mut rate_state,
        };

        let result = verify_action_request_with(
            &req,
            t,
            &is_revoked,
            &mut replay,
            &mut rate,
            &FailClosedCustomEvaluator,
            &FailClosedHumanConfirm,
        );
        assert!(matches!(result, Err(MaatError::Revoked)));
    }

    #[test]
    fn replay_store_callback_used_instead_of_internal_state() {
        let principal = Keypair::generate();
        let agent = Keypair::generate();
        let t = 1_000_000;
        let d = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t)
        .not_after(t + 3600)
        .build(&principal)
        .unwrap();
        let anchor = Anchor::builder(d.id.clone())
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .created_at(t)
            .build(&agent)
            .unwrap();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        // Custom replay store that always claims replay.
        struct AlwaysReplay;
        impl ReplayStore for AlwaysReplay {
            fn check_and_record(
                &mut self,
                _: ([u8; 16], [u8; 16]),
                _: u64,
            ) -> Result<bool> {
                Ok(false)
            }
        }
        struct NeverRate;
        impl RateStore for NeverRate {
            fn check_and_record(
                &mut self,
                _: &ObjectId,
                _: u32,
                _: u64,
                _: u64,
            ) -> Result<bool> {
                Ok(true)
            }
        }

        let is_revoked = |_: &ObjectId| false;
        let result = verify_action_request_with(
            &req,
            t,
            &is_revoked,
            &mut AlwaysReplay,
            &mut NeverRate,
            &FailClosedCustomEvaluator,
            &FailClosedHumanConfirm,
        );
        assert!(matches!(result, Err(MaatError::ReplayDetected)));
    }

    #[test]
    fn custom_constraint_dispatches_to_evaluator() {
        let principal = Keypair::generate();
        let agent = Keypair::generate();
        let t = 1_000_000;
        let d = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::Custom {
            type_uri: "test.example/my_constraint/v1".into(),
            value: b"payload".to_vec(),
        }])
        .not_before(t)
        .not_after(t + 3600)
        .build(&principal)
        .unwrap();
        let anchor = Anchor::builder(d.id.clone())
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .created_at(t)
            .build(&agent)
            .unwrap();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        struct PermissiveEvaluator;
        impl CustomConstraintEvaluator for PermissiveEvaluator {
            fn evaluate(
                &self,
                type_uri: &str,
                _value: &[u8],
                _ctx: &CustomConstraintContext,
            ) -> Result<()> {
                if type_uri == "test.example/my_constraint/v1" {
                    Ok(())
                } else {
                    Err(MaatError::ConstraintViolated("unknown".into()))
                }
            }
        }
        struct NeverRate;
        impl RateStore for NeverRate {
            fn check_and_record(&mut self, _: &ObjectId, _: u32, _: u64, _: u64) -> Result<bool> {
                Ok(true)
            }
        }
        struct AlwaysFreshReplay;
        impl ReplayStore for AlwaysFreshReplay {
            fn check_and_record(&mut self, _: ([u8; 16], [u8; 16]), _: u64) -> Result<bool> {
                Ok(true)
            }
        }

        let result = verify_action_request_with(
            &req,
            t,
            &|_| false,
            &mut AlwaysFreshReplay,
            &mut NeverRate,
            &PermissiveEvaluator,
            &FailClosedHumanConfirm,
        );
        assert!(result.is_ok());
    }
}
