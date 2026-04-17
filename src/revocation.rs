use serde::{Deserialize, Serialize};

use crate::crypto::{object_id, verify_signature, Signer};
use crate::serialize::canonical_revocation_bytes;
use crate::types::*;

/// A Revocation: principal revokes a delegation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Revocation {
    pub version: u8,
    #[serde(rename = "type")]
    pub obj_type: u8,
    pub id: ObjectId,
    pub delegation_id: ObjectId,
    pub revoked_at: u64,
    pub reason: RevocationReason,
    pub principal: PublicKey,
    pub signature: Signature,
}

impl Revocation {
    /// Create and sign a Revocation.
    pub fn new<S: Signer>(
        signer: &S,
        delegation_id: ObjectId,
        reason: RevocationReason,
    ) -> Result<Self> {
        let mut rev = Revocation {
            version: PROTOCOL_VERSION,
            obj_type: ObjectType::Revocation as u8,
            id: ObjectId::zero(),
            delegation_id,
            revoked_at: now()?,
            reason,
            principal: signer.public_key(),
            signature: Signature {
                algorithm: SignatureAlgorithm::Ed25519,
                value: vec![],
            },
        };

        let canonical = canonical_revocation_bytes(&rev);
        rev.signature = signer.sign(&canonical)?;
        rev.id = object_id(&canonical);

        Ok(rev)
    }

    /// Verify the principal's signature.
    pub fn verify_signature(&self) -> Result<()> {
        let canonical = canonical_revocation_bytes(self);
        verify_signature(&self.principal, &canonical, &self.signature)
    }

    /// Create a Revocation with explicit timestamp (for test vector generation).
    pub fn new_deterministic<S: Signer>(
        signer: &S,
        delegation_id: ObjectId,
        reason: RevocationReason,
        revoked_at: u64,
    ) -> Result<Self> {
        let mut rev = Revocation {
            version: PROTOCOL_VERSION,
            obj_type: ObjectType::Revocation as u8,
            id: ObjectId::zero(),
            delegation_id,
            revoked_at,
            reason,
            principal: signer.public_key(),
            signature: Signature {
                algorithm: SignatureAlgorithm::Ed25519,
                value: vec![],
            },
        };

        let canonical = canonical_revocation_bytes(&rev);
        rev.signature = signer.sign(&canonical)?;
        rev.id = object_id(&canonical);

        Ok(rev)
    }
}
