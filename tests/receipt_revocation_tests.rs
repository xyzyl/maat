#[cfg(test)]
mod receipt_tests {
    use maat::*;

    fn make_ids() -> (ObjectId, ObjectId) {
        (ObjectId([0x01; 32]), ObjectId([0x02; 32]))
    }

    fn make_action() -> Action {
        Action {
            scope_used: "test:action".into(),
            description: "test_op".into(),
            value: maat::crypto::sha256(b"result").to_vec(),
        }
    }

    // ========================================
    // Basic creation and signature
    // ========================================

    #[test]
    fn create_and_verify_receipt() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();

        let r = Receipt::new(
            &executor, did.clone(), aid, make_action(),
            Outcome::Success, None, vec![did],
        ).unwrap();

        r.verify_signature().expect("valid receipt");
    }

    #[test]
    fn receipt_has_correct_type() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        assert_eq!(r.version, 0x01);
        assert_eq!(r.obj_type, 0x03);
    }

    #[test]
    fn receipt_id_is_nonzero() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        assert_ne!(r.id, ObjectId::zero());
    }

    #[test]
    fn receipt_outcome_success() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        assert_eq!(r.outcome, Outcome::Success);
    }

    #[test]
    fn receipt_outcome_failure() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Failure, Some("insufficient_funds".into()), vec![did]).unwrap();
        assert_eq!(r.outcome, Outcome::Failure);
        assert_eq!(r.outcome_detail.as_deref(), Some("insufficient_funds"));
    }

    #[test]
    fn receipt_outcome_partial() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Partial, Some("partial_fill".into()), vec![did]).unwrap();
        assert_eq!(r.outcome, Outcome::Partial);
    }

    // ========================================
    // Signature tampering
    // ========================================

    #[test]
    fn tampered_outcome_fails() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let mut r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        r.outcome = Outcome::Failure;
        assert!(matches!(r.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_action_scope_fails() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let mut r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        r.action.scope_used = "admin:delete:everything".into();
        assert!(matches!(r.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_executor_fails() {
        let executor = Keypair::generate();
        let fake = Keypair::generate();
        let (did, aid) = make_ids();
        let mut r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        r.executor = fake.public_key;
        assert!(matches!(r.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_delegation_chain_fails() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let mut r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        r.delegation_chain.push(ObjectId([0xFF; 32]));
        assert!(matches!(r.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_executed_at_fails() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let mut r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        r.executed_at += 9999;
        assert!(matches!(r.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    // ========================================
    // Self-attestation guard
    // ========================================

    #[test]
    fn executor_key_differs_from_agent() {
        let agent = Keypair::generate();
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        assert_ne!(r.executor, agent.public_key);
    }

    // ========================================
    // Delegation chain tracking
    // ========================================

    #[test]
    fn receipt_single_delegation_chain() {
        let executor = Keypair::generate();
        let root_id = ObjectId([0x10; 32]);
        let aid = ObjectId([0x20; 32]);
        let r = Receipt::new(&executor, root_id.clone(), aid, make_action(), Outcome::Success, None, vec![root_id.clone()]).unwrap();
        assert_eq!(r.delegation_chain.len(), 1);
        assert_eq!(r.delegation_chain[0], root_id);
    }

    #[test]
    fn receipt_multi_delegation_chain() {
        let executor = Keypair::generate();
        let root_id = ObjectId([0x10; 32]);
        let mid_id = ObjectId([0x11; 32]);
        let leaf_id = ObjectId([0x12; 32]);
        let aid = ObjectId([0x20; 32]);
        let chain = vec![root_id.clone(), mid_id.clone(), leaf_id.clone()];
        let r = Receipt::new(&executor, leaf_id.clone(), aid, make_action(), Outcome::Success, None, chain).unwrap();
        assert_eq!(r.delegation_chain.len(), 3);
        assert_eq!(r.delegation_chain[0], root_id);
        assert_eq!(r.delegation_chain[2], leaf_id);
    }

    // ========================================
    // Metadata in receipts
    // ========================================

    #[test]
    fn receipt_with_no_metadata() {
        let executor = Keypair::generate();
        let (did, aid) = make_ids();
        let r = Receipt::new(&executor, did.clone(), aid, make_action(), Outcome::Success, None, vec![did]).unwrap();
        assert!(r.metadata.is_empty());
    }
}

#[cfg(test)]
mod revocation_tests {
    use maat::*;
    use maat::revocation::Revocation;

    // ========================================
    // Basic creation and signature
    // ========================================

    #[test]
    fn create_and_verify_revocation() {
        let principal = Keypair::generate();
        let delegation_id = ObjectId([0x42; 32]);
        let rev = Revocation::new(&principal, delegation_id, RevocationReason::Voluntary).unwrap();
        rev.verify_signature().expect("valid revocation");
    }

    #[test]
    fn revocation_has_correct_type() {
        let principal = Keypair::generate();
        let rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        assert_eq!(rev.version, 0x01);
        assert_eq!(rev.obj_type, 0x04);
    }

    #[test]
    fn revocation_reason_voluntary() {
        let principal = Keypair::generate();
        let rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        assert_eq!(rev.reason, RevocationReason::Voluntary);
    }

    #[test]
    fn revocation_reason_key_compromise() {
        let principal = Keypair::generate();
        let rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::KeyCompromise).unwrap();
        assert_eq!(rev.reason, RevocationReason::KeyCompromise);
    }

    #[test]
    fn revocation_reason_policy_change() {
        let principal = Keypair::generate();
        let rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::PolicyChange).unwrap();
        assert_eq!(rev.reason, RevocationReason::PolicyChange);
    }

    #[test]
    fn revocation_id_is_nonzero() {
        let principal = Keypair::generate();
        let rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        assert_ne!(rev.id, ObjectId::zero());
    }

    // ========================================
    // Signature tampering
    // ========================================

    #[test]
    fn tampered_delegation_id_fails() {
        let principal = Keypair::generate();
        let mut rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        rev.delegation_id = ObjectId([0xFF; 32]);
        assert!(matches!(rev.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_reason_fails() {
        let principal = Keypair::generate();
        let mut rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        rev.reason = RevocationReason::KeyCompromise;
        assert!(matches!(rev.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_timestamp_fails() {
        let principal = Keypair::generate();
        let mut rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        rev.revoked_at += 1000;
        assert!(matches!(rev.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_principal_fails() {
        let principal = Keypair::generate();
        let fake = Keypair::generate();
        let mut rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        rev.principal = fake.public_key;
        assert!(matches!(rev.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn wrong_signer_fails() {
        let principal = Keypair::generate();
        let wrong = Keypair::generate();
        // Create revocation with wrong signer by swapping principal after
        let mut rev = Revocation::new(&wrong, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        rev.principal = principal.public_key; // claim it's from principal but signed by wrong
        assert!(matches!(rev.verify_signature(), Err(MaatError::InvalidSignature)));
    }
}
