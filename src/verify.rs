use std::collections::{HashMap, HashSet};

use crate::anchor::Anchor;
use crate::delegation::Delegation;
use crate::receipt::Receipt;
use crate::revocation::Revocation;
use crate::scope::{scope_contained, scope_permits};
use crate::types::*;

/// An action request bundle submitted to an executing system.
pub struct ActionRequest {
    /// The leaf delegation (the one directly authorizing the agent).
    pub delegation: Delegation,
    /// Full chain from root to leaf (includes the leaf).
    pub delegation_chain: Vec<Delegation>,
    /// The agent's state anchor.
    pub anchor: Anchor,
    /// What the agent wants done.
    pub action_scope: String,
    /// Optional domain for DomainAllow/DomainDeny constraint enforcement.
    pub domain: Option<String>,
}

/// A simple in-memory nonce + revocation store for verification.
///
/// The nonce cache stores entries with TTL values (delegation expiry) so stale
/// entries can be evicted, preventing unbounded memory growth (M2).
pub struct VerificationContext {
    /// Set of revoked delegation IDs.
    pub revoked: HashSet<ObjectId>,
    /// Map of seen (delegation_nonce, anchor_nonce) → delegation expiry time.
    /// Entries are evicted when the delegation expiry is in the past.
    pub seen_nonces: HashMap<([u8; 16], [u8; 16]), u64>,
    /// Rate limit counters: delegation ObjectId → list of invocation timestamps.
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

    /// Revoke a delegation by its ObjectId (unchecked — for testing and
    /// internal use where the revocation object is not available).
    pub fn revoke_by_id(&mut self, id: ObjectId) {
        self.revoked.insert(id);
    }

    /// Revoke a delegation using a signed Revocation object.
    ///
    /// Verifies the revocation signature and checks that the revoker's
    /// public key matches the delegation's principal (M4).
    pub fn revoke(
        &mut self,
        revocation: &Revocation,
        delegation_principal: &PublicKey,
    ) -> Result<()> {
        // Verify the revocation's own signature
        revocation.verify_signature()?;

        // Verify the revoker is the delegation's principal
        if revocation.principal != *delegation_principal {
            return Err(MaatError::RevocationPrincipalMismatch);
        }

        self.revoked.insert(revocation.delegation_id.clone());
        Ok(())
    }

    pub fn is_revoked(&self, id: &ObjectId) -> bool {
        self.revoked.contains(id)
    }

    /// Prune expired nonce entries to prevent unbounded memory growth (M2).
    pub fn prune_expired_nonces(&mut self, current_time: u64) {
        self.seen_nonces.retain(|_, expiry| *expiry >= current_time);
    }

    /// Verify a full ActionRequest. Returns Ok(()) if the request is valid.
    pub fn verify_action_request(
        &mut self,
        req: &ActionRequest,
        current_time: u64,
    ) -> Result<()> {
        // Prune stale nonce entries before processing (M2)
        self.prune_expired_nonces(current_time);

        // 1. Verify the full delegation chain (C5)
        let is_revoked = |id: &ObjectId| self.revoked.contains(id);

        // Full verification on the leaf delegation (recursive chain walk)
        req.delegation.verify(current_time, &is_revoked)?;

        // Also fully verify every delegation in the chain — not just signatures (C5)
        for d in &req.delegation_chain {
            d.verify(current_time, &is_revoked)?;
        }

        // Validate scope attenuation between consecutive chain members (C5)
        for pair in req.delegation_chain.windows(2) {
            let parent = &pair[0];
            let child = &pair[1];

            // Child's principal must be parent's agent
            if child.principal != parent.agent {
                return Err(MaatError::ChainMismatch);
            }

            // Child scope must be contained by parent scope
            if !scope_contained(&child.scope, &parent.scope) {
                return Err(MaatError::ScopeNotContained);
            }
        }

        // 2. Verify the anchor
        req.anchor.verify_signature()?;

        // Anchor agent must match delegation agent
        if req.anchor.agent != req.delegation.agent {
            return Err(MaatError::AnchorAgentMismatch);
        }

        // Anchor must reference this delegation
        if req.anchor.delegation_id != req.delegation.id {
            return Err(MaatError::AnchorDelegationNotFound);
        }

        // Anchor created_at must not be in the future (S4)
        if req.anchor.created_at > current_time {
            return Err(MaatError::AnchorInFuture);
        }

        // 3. Anchor freshness
        if !req.anchor.is_fresh_at(current_time) {
            return Err(MaatError::AnchorTooStale);
        }

        // 4. Constraint enforcement (M3)
        for c in &req.delegation.constraints {
            match c {
                Constraint::RequireAnchorFreshness { max_age_seconds } => {
                    if req.anchor.max_staleness > *max_age_seconds {
                        return Err(MaatError::AnchorFreshnessExceedsConstraint);
                    }
                }
                Constraint::DomainAllow { domains } => {
                    match &req.domain {
                        Some(domain) => {
                            if !domains.iter().any(|d| d == domain) {
                                return Err(MaatError::ConstraintViolated(
                                    format!("domain '{}' not in allow list", domain),
                                ));
                            }
                        }
                        None => {
                            // Domain info required but not provided — fail closed
                            return Err(MaatError::ConstraintViolated(
                                "domain_allow constraint present but no domain provided in request".into(),
                            ));
                        }
                    }
                }
                Constraint::DomainDeny { domains } => {
                    match &req.domain {
                        Some(domain) => {
                            if domains.iter().any(|d| d == domain) {
                                return Err(MaatError::ConstraintViolated(
                                    format!("domain '{}' is denied", domain),
                                ));
                            }
                        }
                        None => {
                            // Domain info required but not provided — fail closed
                            return Err(MaatError::ConstraintViolated(
                                "domain_deny constraint present but no domain provided in request".into(),
                            ));
                        }
                    }
                }
                Constraint::MaxRate {
                    count,
                    period_seconds,
                } => {
                    let counter = self
                        .rate_counters
                        .entry(req.delegation.id.clone())
                        .or_default();

                    // Prune timestamps outside the window
                    let window_start = current_time.saturating_sub(*period_seconds);
                    counter.retain(|ts| *ts >= window_start);

                    if counter.len() >= *count as usize {
                        return Err(MaatError::ConstraintViolated(
                            format!(
                                "max_rate exceeded: {} invocations in {} seconds (limit: {})",
                                counter.len(),
                                period_seconds,
                                count
                            ),
                        ));
                    }

                    // Record this invocation
                    counter.push(current_time);
                }
                Constraint::RequireHumanConfirm { .. } => {
                    // Fail closed — cannot verify human confirmation automatically
                    return Err(MaatError::ConstraintViolated(
                        "require_human_confirm constraint cannot be automatically verified — fail closed".into(),
                    ));
                }
                Constraint::Custom { type_uri, .. } => {
                    // Fail closed — unknown constraint types cannot be verified
                    return Err(MaatError::ConstraintViolated(
                        format!(
                            "custom constraint '{}' cannot be automatically verified — fail closed",
                            type_uri
                        ),
                    ));
                }
                Constraint::MaxValue { .. } => {
                    // MaxValue enforcement requires value context from the action,
                    // which is application-specific. Silently accepted here as the
                    // executor is expected to enforce value limits at action time.
                }
            }
        }

        // 5. Action scope must be permitted by delegation
        if !scope_permits(&req.delegation.scope, &req.action_scope) {
            return Err(MaatError::ActionScopeNotContained);
        }

        // 6. Replay detection (with TTL-bounded nonce cache)
        let nonce_pair = (req.delegation.nonce.0, req.anchor.nonce.0);
        if self.seen_nonces.contains_key(&nonce_pair) {
            return Err(MaatError::ReplayDetected);
        }
        // Store with delegation expiry for TTL-based eviction
        self.seen_nonces.insert(nonce_pair, req.delegation.not_after);

        Ok(())
    }

    /// Verify a receipt's signature and basic structure.
    pub fn verify_receipt(&self, receipt: &Receipt) -> Result<()> {
        receipt.verify_signature()
    }

    /// Verify a receipt against a delegation chain, including self-attestation
    /// detection (M5).
    ///
    /// The spec (§6.4) says "An agent MUST NOT issue Receipts for its own
    /// actions." This method checks that the receipt's executor public key
    /// differs from every agent key in the delegation chain.
    pub fn verify_receipt_for_delegation(
        &self,
        receipt: &Receipt,
        delegation_chain: &[Delegation],
    ) -> Result<()> {
        // Verify the receipt's own signature
        receipt.verify_signature()?;

        // Check self-attestation: executor must not be any agent in the chain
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
