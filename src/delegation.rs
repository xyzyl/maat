use serde::{Deserialize, Serialize};

use crate::crypto::{object_id, verify_signature};
use crate::scope::{scope_contained, validate_atom, ScopeExpr};
use crate::serialize::canonical_delegation_bytes;
use crate::types::*;

/// A Delegation: principal P grants agent A authority within scope S.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delegation {
    pub version: u8,
    #[serde(rename = "type")]
    pub obj_type: u8,
    pub id: ObjectId,
    pub principal: PublicKey,
    pub agent: PublicKey,
    pub scope: ScopeExpr,
    #[serde(default)]
    pub constraints: Vec<Constraint>,
    pub not_before: u64,
    pub not_after: u64,
    pub max_depth: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_chain: Option<Vec<Delegation>>,
    pub nonce: Nonce,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
    pub signature: Signature,
}

/// Builder for creating delegations.
///
/// The principal keypair is provided at `build()` time (not consumed during
/// the builder chain) so that callers can reuse the same keypair for
/// multiple delegations without cloning.
pub struct DelegationBuilder {
    principal_public_key: Option<PublicKey>,
    agent: PublicKey,
    scope: ScopeExpr,
    constraints: Vec<Constraint>,
    not_before: Option<u64>,
    not_after: Option<u64>,
    max_depth: u8,
    parent_id: Option<ObjectId>,
    parent_chain: Option<Vec<Delegation>>,
    metadata: Metadata,
    nonce: Option<Nonce>,
}

impl DelegationBuilder {
    pub fn new(agent: PublicKey, scope: ScopeExpr) -> Self {
        DelegationBuilder {
            principal_public_key: None,
            agent,
            scope,
            constraints: vec![],
            not_before: None,
            not_after: None,
            max_depth: 0,
            parent_id: None,
            parent_chain: None,
            metadata: Metadata::new(),
            nonce: None,
        }
    }

    /// Set the principal's public key for the delegation.
    /// The actual signing keypair is provided at `build()` time.
    pub fn principal(mut self, pk: PublicKey) -> Self {
        self.principal_public_key = Some(pk);
        self
    }

    pub fn constraints(mut self, c: Vec<Constraint>) -> Self {
        self.constraints = c;
        self
    }

    pub fn not_before(mut self, t: u64) -> Self {
        self.not_before = Some(t);
        self
    }

    pub fn not_after(mut self, t: u64) -> Self {
        self.not_after = Some(t);
        self
    }

    pub fn max_depth(mut self, d: u8) -> Self {
        self.max_depth = d;
        self
    }

    pub fn parent(mut self, id: ObjectId, chain: Vec<Delegation>) -> Self {
        self.parent_id = Some(id);
        self.parent_chain = Some(chain);
        self
    }

    pub fn metadata(mut self, m: Metadata) -> Self {
        self.metadata = m;
        self
    }

    /// Set an explicit nonce (for deterministic test vector generation).
    pub fn nonce(mut self, n: Nonce) -> Self {
        self.nonce = Some(n);
        self
    }

    /// Sign and build the Delegation.
    ///
    /// The principal keypair is borrowed — callers retain ownership and can
    /// reuse it for additional delegations.
    /// The signer identity is provided here (so builders can be held easily).
    /// Temporal defaults are captured at build() time (not at `new()` time)
    /// so that builders held across time boundaries get accurate values.
    pub fn build<S: crate::crypto::Signer>(self, signer: &S) -> Result<Delegation> {
        // Validate scope atoms (M1)
        for atom in &self.scope.grant {
            if !validate_atom(atom) {
                return Err(MaatError::InvalidScopeAtom(atom.clone()));
            }
        }
        for atom in &self.scope.deny {
            if !validate_atom(atom) {
                return Err(MaatError::InvalidScopeAtom(atom.clone()));
            }
        }

        // Temporal defaults captured at build() time (C2 + Y3)
        let current_time = now()?;
        let not_before = self.not_before.unwrap_or(current_time);
        let not_after = self.not_after.unwrap_or(current_time + 86400);

        // Use the provided signer's public key, or an explicitly set one
        let principal_pk = self
            .principal_public_key
            .unwrap_or_else(|| signer.public_key());

        let mut delegation = Delegation {
            version: PROTOCOL_VERSION,
            obj_type: ObjectType::Delegation as u8,
            id: ObjectId::zero(),
            principal: principal_pk,
            agent: self.agent,
            scope: self.scope,
            constraints: self.constraints,
            not_before,
            not_after,
            max_depth: self.max_depth,
            parent_id: self.parent_id,
            parent_chain: self.parent_chain,
            nonce: self.nonce.unwrap_or_else(Nonce::random),
            metadata: self.metadata,
            signature: Signature {
                algorithm: SignatureAlgorithm::Ed25519,
                value: vec![],
            },
        };

        // Compute canonical bytes for signing (excludes id and signature)
        let canonical = canonical_delegation_bytes(&delegation);
        delegation.signature = signer.sign(&canonical)?;
        delegation.id = object_id(&canonical);

        Ok(delegation)
    }
}

impl Delegation {
    pub fn builder(agent: PublicKey, scope: ScopeExpr) -> DelegationBuilder {
        DelegationBuilder::new(agent, scope)
    }

    /// Verify this delegation (standalone, no chain walk).
    pub fn verify_signature(&self) -> Result<()> {
        let canonical = canonical_delegation_bytes(self);
        verify_signature(&self.principal, &canonical, &self.signature)
    }

    /// Full verification including chain, temporal checks, scope attenuation.
    /// `current_time` is the timestamp to verify against.
    /// `is_revoked` is a callback to check revocation status.
    pub fn verify(
        &self,
        current_time: u64,
        is_revoked: &dyn Fn(&ObjectId) -> bool,
    ) -> Result<()> {
        // Version check
        if self.version != PROTOCOL_VERSION {
            return Err(MaatError::UnsupportedVersion(self.version));
        }

        // Signature
        self.verify_signature()?;

        // Temporal
        if current_time < self.not_before {
            return Err(MaatError::DelegationNotYetActive);
        }
        if current_time > self.not_after {
            return Err(MaatError::DelegationExpired);
        }

        // Revocation
        if is_revoked(&self.id) {
            return Err(MaatError::Revoked);
        }

        // Parent chain verification
        if let Some(parent_id) = &self.parent_id {
            let chain = self
                .parent_chain
                .as_ref()
                .ok_or(MaatError::MissingDelegationChain)?;

            // Find the immediate parent
            let parent = chain
                .iter()
                .find(|d| d.id == *parent_id)
                .ok_or(MaatError::MissingDelegationChain)?;

            // Verify parent recursively
            parent.verify(current_time, is_revoked)?;

            // Principal of this delegation must be agent of parent
            if self.principal != parent.agent {
                return Err(MaatError::ChainMismatch);
            }

            // Scope containment
            if !scope_contained(&self.scope, &parent.scope) {
                return Err(MaatError::ScopeNotContained);
            }

            // Max depth
            if parent.max_depth == 0 {
                return Err(MaatError::MaxDepthExceeded);
            }
            if self.max_depth >= parent.max_depth {
                return Err(MaatError::MaxDepthExceeded);
            }

            // Temporal containment
            if self.not_before < parent.not_before || self.not_after > parent.not_after {
                return Err(MaatError::TemporalBoundsExceedParent);
            }

            // Constraint inheritance: all parent constraints must exist in child (equal or stricter)
            for pc in &parent.constraints {
                if !constraint_inherited(pc, &self.constraints) {
                    return Err(MaatError::ConstraintNotInherited);
                }
            }
        }

        Ok(())
    }
}

/// Check if a parent constraint is inherited (present and equal-or-stricter) in child constraints.
fn constraint_inherited(parent_constraint: &Constraint, child_constraints: &[Constraint]) -> bool {
    child_constraints.iter().any(|cc| match (parent_constraint, cc) {
        (
            Constraint::MaxValue {
                currency: pc,
                amount: pa,
                decimals: pd,
            },
            Constraint::MaxValue {
                currency: cc_cur,
                amount: ca,
                decimals: cd,
            },
        ) => pc == cc_cur && pd == cd && ca <= pa,
        (
            Constraint::MaxRate {
                count: pc,
                period_seconds: pp,
            },
            Constraint::MaxRate {
                count: cc_count,
                period_seconds: cp,
            },
        ) => cc_count <= pc && cp <= pp,
        (
            Constraint::RequireAnchorFreshness {
                max_age_seconds: pa,
            },
            Constraint::RequireAnchorFreshness {
                max_age_seconds: ca,
            },
        ) => ca <= pa,
        (
            Constraint::DomainAllow { domains: pd },
            Constraint::DomainAllow { domains: cd },
        ) => {
            // Child domains must be subset of parent domains
            cd.iter().all(|d| pd.contains(d))
        }
        (
            Constraint::DomainDeny { domains: pd },
            Constraint::DomainDeny { domains: cd },
        ) => {
            // Child must deny at least everything parent denies
            pd.iter().all(|d| cd.contains(d))
        }
        // Same variant, exact match as fallback
        (a, b) => a == b,
    })
}
