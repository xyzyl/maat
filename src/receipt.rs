use serde::{Deserialize, Serialize};

use crate::crypto::{object_id, verify_signature, Signer};
use crate::serialize::canonical_receipt_bytes;
use crate::types::*;

/// A Receipt: executor certifies what happened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub version: u8,
    #[serde(rename = "type")]
    pub obj_type: u8,
    pub id: ObjectId,
    pub executor: PublicKey,
    pub delegation_id: ObjectId,
    pub anchor_id: ObjectId,
    pub action: Action,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome_detail: Option<String>,
    pub executed_at: u64,
    pub delegation_chain: Vec<ObjectId>,
    pub nonce: Nonce,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
    pub signature: Signature,
}

impl Receipt {
    /// Create and sign a new Receipt.
    pub fn new<S: Signer>(
        signer: &S,
        delegation_id: ObjectId,
        anchor_id: ObjectId,
        action: Action,
        outcome: Outcome,
        outcome_detail: Option<String>,
        delegation_chain: Vec<ObjectId>,
    ) -> Result<Self> {
        let mut receipt = Receipt {
            version: PROTOCOL_VERSION,
            obj_type: ObjectType::Receipt as u8,
            id: ObjectId::zero(),
            executor: signer.public_key(),
            delegation_id,
            anchor_id,
            action,
            outcome,
            outcome_detail,
            executed_at: now()?,
            delegation_chain,
            nonce: Nonce::random(),
            metadata: Metadata::new(),
            signature: Signature {
                algorithm: SignatureAlgorithm::Ed25519,
                value: vec![],
            },
        };

        let canonical = canonical_receipt_bytes(&receipt);
        receipt.signature = signer.sign(&canonical)?;
        receipt.id = object_id(&canonical);

        Ok(receipt)
    }

    /// Verify the executor's signature.
    pub fn verify_signature(&self) -> Result<()> {
        let canonical = canonical_receipt_bytes(self);
        verify_signature(&self.executor, &canonical, &self.signature)
    }

    /// Create a Receipt with explicit nonce and timestamp (for test vector generation).
    pub fn new_deterministic<S: Signer>(
        signer: &S,
        delegation_id: ObjectId,
        anchor_id: ObjectId,
        action: Action,
        outcome: Outcome,
        outcome_detail: Option<String>,
        delegation_chain: Vec<ObjectId>,
        nonce: Nonce,
        executed_at: u64,
    ) -> Result<Self> {
        let mut receipt = Receipt {
            version: PROTOCOL_VERSION,
            obj_type: ObjectType::Receipt as u8,
            id: ObjectId::zero(),
            executor: signer.public_key(),
            delegation_id,
            anchor_id,
            action,
            outcome,
            outcome_detail,
            executed_at,
            delegation_chain,
            nonce,
            metadata: Metadata::new(),
            signature: Signature {
                algorithm: SignatureAlgorithm::Ed25519,
                value: vec![],
            },
        };

        let canonical = canonical_receipt_bytes(&receipt);
        receipt.signature = signer.sign(&canonical)?;
        receipt.id = object_id(&canonical);

        Ok(receipt)
    }
}
