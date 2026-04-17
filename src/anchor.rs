use serde::{Deserialize, Serialize};

use crate::crypto::{object_id, verify_signature, Signer};
use crate::serialize::canonical_anchor_bytes;
use crate::types::*;

/// A state Anchor: agent commits to observed state before acting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Anchor {
    pub version: u8,
    #[serde(rename = "type")]
    pub obj_type: u8,
    pub id: ObjectId,
    pub agent: PublicKey,
    pub delegation_id: ObjectId,
    pub state_entries: Vec<StateEntry>,
    pub created_at: u64,
    pub max_staleness: u64,
    pub contingency: Contingency,
    pub nonce: Nonce,
    pub signature: Signature,
}

impl Anchor {
    /// Create a fluent builder for Anchor
    pub fn builder(delegation_id: ObjectId) -> AnchorBuilder {
        AnchorBuilder {
            delegation_id,
            state_entries: Vec::new(),
            max_staleness: 300,
            contingency: Contingency::Abort,
            nonce: None,
            created_at: None,
        }
    }

    /// Verify signature only.
    pub fn verify_signature(&self) -> Result<()> {
        let canonical = canonical_anchor_bytes(self);
        verify_signature(&self.agent, &canonical, &self.signature)
    }

    /// Check if the anchor is still fresh at the given time.
    pub fn is_fresh_at(&self, time: u64) -> bool {
        time <= self.created_at + self.max_staleness
    }
}

/// Fluent builder for creating Anchors
pub struct AnchorBuilder {
    delegation_id: ObjectId,
    state_entries: Vec<StateEntry>,
    max_staleness: u64,
    contingency: Contingency,
    nonce: Option<Nonce>,
    created_at: Option<u64>,
}

impl AnchorBuilder {
    /// Add a single state entry
    pub fn add_state_entry(mut self, entry: StateEntry) -> Self {
        self.state_entries.push(entry);
        self
    }

    /// Set all state entries at once
    pub fn state_entries(mut self, entries: Vec<StateEntry>) -> Self {
        self.state_entries = entries;
        self
    }

    /// Set the maximum staleness window in seconds
    pub fn max_staleness(mut self, val: u64) -> Self {
        self.max_staleness = val;
        self
    }

    /// Set the contingency action string or enum (from protocol specs)
    pub fn contingency(mut self, contingency: Contingency) -> Self {
        self.contingency = contingency;
        self
    }

    /// Explicity set the nonce (primarily for testing)
    pub fn nonce(mut self, nonce: Nonce) -> Self {
        self.nonce = Some(nonce);
        self
    }

    /// Explicitly set the creation time (primarily for testing)
    pub fn created_at(mut self, ts: u64) -> Self {
        self.created_at = Some(ts);
        self
    }

    /// Build and sign the Anchor
    pub fn build<S: Signer>(self, signer: &S) -> Result<Anchor> {
        let mut anchor = Anchor {
            version: PROTOCOL_VERSION,
            obj_type: ObjectType::Anchor as u8,
            id: ObjectId::zero(),
            agent: signer.public_key(),
            delegation_id: self.delegation_id,
            state_entries: self.state_entries,
            created_at: match self.created_at {
                Some(t) => t,
                None => now()?,
            },
            max_staleness: self.max_staleness,
            contingency: self.contingency,
            nonce: self.nonce.unwrap_or_else(Nonce::random),
            signature: Signature {
                algorithm: SignatureAlgorithm::Ed25519,
                value: vec![],
            },
        };

        let canonical = canonical_anchor_bytes(&anchor);
        anchor.signature = signer.sign(&canonical)?;
        anchor.id = object_id(&canonical);

        Ok(anchor)
    }
}
