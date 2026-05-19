#[cfg(test)]
mod edge_case_tests {
    use maat::*;
    use maat::scope::ScopeExpr;
    use maat::verify::{ActionRequest, VerificationContext};
    use maat::revocation::Revocation;

    // ========================================
    // Deep delegation chains (depth 3-5)
    // ========================================

    #[test]
    fn four_level_delegation_chain() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();
        let c = Keypair::generate();
        let d = Keypair::generate();
        let a_pk = a.public_key.clone();
        let b_pk = b.public_key.clone();
        let c_pk = c.public_key.clone();
        let d_pk = d.public_key.clone();

        let no_rev = |_: &ObjectId| false;

        let l0 = Delegation::builder(a_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(3).build(&p).unwrap();

        let l1 = Delegation::builder(b_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(2)
            .parent(l0.id.clone(), vec![l0.clone()]).build(&a).unwrap();

        let l2 = Delegation::builder(c_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .parent(l1.id.clone(), vec![l0.clone(), l1.clone()]).build(&b).unwrap();

        let l3 = Delegation::builder(d_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(l2.id.clone(), vec![l0.clone(), l1.clone(), l2.clone()]).build(&c).unwrap();

        l3.verify(t, &no_rev).expect("4-level chain should work");
    }

    #[test]
    fn five_level_chain_with_scope_narrowing_at_each_level() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate(); let a_pk = a.public_key.clone();
        let b = Keypair::generate(); let b_pk = b.public_key.clone();
        let c = Keypair::generate(); let c_pk = c.public_key.clone();
        let d = Keypair::generate(); let d_pk = d.public_key.clone();
        let e = Keypair::generate(); let e_pk = e.public_key.clone();
        let no_rev = |_: &ObjectId| false;

        let l0 = Delegation::builder(a_pk, ScopeExpr::new(vec!["org".into()]))
            .not_before(t).not_after(t + 3600).max_depth(4).build(&p).unwrap();

        let l1 = Delegation::builder(b_pk, ScopeExpr::new(vec!["org:dept".into()]))
            .not_before(t).not_after(t + 3600).max_depth(3)
            .parent(l0.id.clone(), vec![l0.clone()]).build(&a).unwrap();

        let l2 = Delegation::builder(c_pk, ScopeExpr::new(vec!["org:dept:team".into()]))
            .not_before(t).not_after(t + 3600).max_depth(2)
            .parent(l1.id.clone(), vec![l0.clone(), l1.clone()]).build(&b).unwrap();

        let l3 = Delegation::builder(d_pk, ScopeExpr::new(vec!["org:dept:team:project".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .parent(l2.id.clone(), vec![l0.clone(), l1.clone(), l2.clone()]).build(&c).unwrap();

        let l4 = Delegation::builder(e_pk, ScopeExpr::new(vec!["org:dept:team:project:task".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(l3.id.clone(), vec![l0.clone(), l1.clone(), l2.clone(), l3.clone()]).build(&d).unwrap();

        l4.verify(t, &no_rev).expect("5-level scope-narrowing chain should work");
    }

    // ========================================
    // Revocation at various chain positions
    // ========================================

    #[test]
    fn revoke_middle_of_three_level_chain() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate(); let a_pk = a.public_key.clone();
        let b = Keypair::generate(); let b_pk = b.public_key.clone();
        let c = Keypair::generate(); let c_pk = c.public_key.clone();

        let l0 = Delegation::builder(a_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(2).build(&p).unwrap();

        let l1 = Delegation::builder(b_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .parent(l0.id.clone(), vec![l0.clone()]).build(&a).unwrap();

        let l2 = Delegation::builder(c_pk, ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(l1.id.clone(), vec![l0.clone(), l1.clone()]).build(&b).unwrap();

        // Revoke the MIDDLE delegation
        let l1_id = l1.id.clone();
        let is_revoked = move |id: &ObjectId| *id == l1_id;

        assert!(matches!(l2.verify(t, &is_revoked), Err(MaatError::Revoked)));
    }

    #[test]
    fn revocation_signature_matches_principal() {
        let principal = Keypair::generate();
        let pk = principal.public_key.clone();
        let rev = Revocation::new(&principal, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        assert_eq!(rev.principal, pk);
    }

    // ========================================
    // Multiple constraints combined
    // ========================================

    #[test]
    fn delegation_with_all_constraint_types() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![
                Constraint::MaxValue { currency: "USD".into(), amount: 50000, decimals: 2 },
                Constraint::MaxRate { count: 5, period_seconds: 3600 },
                Constraint::DomainAllow { domains: vec!["api.example.com".into()] },
                Constraint::DomainDeny { domains: vec!["evil.com".into()] },
                Constraint::RequireAnchorFreshness { max_age_seconds: 120 },
                Constraint::RequireHumanConfirm { threshold: "finance:payment".into() },
                Constraint::Custom { type_uri: "com.acme/special".into(), value: vec![0x01, 0x02] },
            ])
            .not_before(t).not_after(t + 3600)
            .build(&p).unwrap();

        let no_rev = |_: &ObjectId| false;
        d.verify(t, &no_rev).expect("all constraint types should build and verify");
        assert_eq!(d.constraints.len(), 7);
    }

    // ========================================
    // Crypto edge cases
    // ========================================

    #[test]
    fn sha256_empty_input() {
        let hash = maat::crypto::sha256(b"");
        // Known SHA-256 of empty string
        assert_eq!(
            hex(&hash),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_known_input() {
        let hash = maat::crypto::sha256(b"hello");
        assert_eq!(
            hex(&hash),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn object_id_from_different_data_differs() {
        let id1 = maat::crypto::object_id(b"data1");
        let id2 = maat::crypto::object_id(b"data2");
        assert_ne!(id1, id2);
    }

    #[test]
    fn object_id_from_same_data_identical() {
        let id1 = maat::crypto::object_id(b"same");
        let id2 = maat::crypto::object_id(b"same");
        assert_eq!(id1, id2);
    }

    #[test]
    fn keypair_sign_verify_roundtrip() {
        let kp = Keypair::generate();
        let msg = b"test message for signing";
        let sig = kp.sign(msg).unwrap();
        maat::crypto::verify_signature(&kp.public_key, msg, &sig).expect("should verify");
    }

    #[test]
    fn signature_wrong_message_fails() {
        let kp = Keypair::generate();
        let sig = kp.sign(b"original message").unwrap();
        let result = maat::crypto::verify_signature(&kp.public_key, b"different message", &sig);
        assert!(matches!(result, Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn signature_wrong_key_fails() {
        let kp1 = Keypair::generate();
        let kp2 = Keypair::generate();
        let msg = b"test";
        let sig = kp1.sign(msg).unwrap();
        let result = maat::crypto::verify_signature(&kp2.public_key, msg, &sig);
        assert!(matches!(result, Err(MaatError::InvalidSignature)));
    }

    // ========================================
    // ObjectId / Nonce utilities
    // ========================================

    #[test]
    fn object_id_zero_is_all_zeroes() {
        let z = ObjectId::zero();
        assert_eq!(z.0, [0u8; 32]);
    }

    #[test]
    fn object_id_base64_roundtrip() {
        let id = maat::crypto::object_id(b"test");
        let b64 = id.to_base64();
        assert!(!b64.is_empty());
        // Decode back
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let decoded = URL_SAFE_NO_PAD.decode(&b64).unwrap();
        assert_eq!(decoded, id.0.to_vec());
    }

    #[test]
    fn nonce_random_is_unique() {
        let n1 = Nonce::random();
        let n2 = Nonce::random();
        assert_ne!(n1, n2);
    }

    #[test]
    fn nonce_is_16_bytes() {
        let n = Nonce::random();
        assert_eq!(n.0.len(), 16);
    }

    // ========================================
    // Full scenario: multi-agent with revocation
    // ========================================

    #[test]
    fn full_scenario_two_agents_one_revoked() {
        let t = maat::types::now().unwrap();
        let human = Keypair::generate();
        let agent_a = Keypair::generate();
        let agent_b = Keypair::generate();

        let a_pk = agent_a.public_key.clone();
        let b_pk = agent_b.public_key.clone();

        // Human delegates to two agents
        let deleg_a = Delegation::builder(a_pk, ScopeExpr::new(vec!["service:read".into()]))
            .not_before(t).not_after(t + 3600)
            .build(&human).unwrap();

        let deleg_b = Delegation::builder(b_pk, ScopeExpr::new(vec!["service:write".into()]))
            .not_before(t).not_after(t + 3600)
            .build(&human).unwrap();

        let anchor_a = Anchor::builder(deleg_a.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&agent_a).unwrap();
        let anchor_b = Anchor::builder(deleg_b.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&agent_b).unwrap();

        let mut ctx = VerificationContext::new();

        // Agent A acts — ok
        let req_a = ActionRequest {
            delegation: deleg_a.clone(),
            delegation_chain: vec![deleg_a.clone()],
            anchor: anchor_a,
            action_scope: "service:read".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        ctx.verify_action_request(&req_a, t).expect("agent A ok");

        // Revoke delegation A
        ctx.revoke_by_id(deleg_a.id.clone());

        // Agent B still works
        let req_b = ActionRequest {
            delegation: deleg_b.clone(),
            delegation_chain: vec![deleg_b.clone()],
            anchor: anchor_b,
            action_scope: "service:write".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        ctx.verify_action_request(&req_b, t).expect("agent B unaffected");

        // Agent A now fails
        let anchor_a2 = Anchor::builder(deleg_a.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&agent_a).unwrap();
        let req_a2 = ActionRequest {
            delegation: deleg_a.clone(),
            delegation_chain: vec![deleg_a.clone()],
            anchor: anchor_a2,
            action_scope: "service:read".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        assert!(matches!(ctx.verify_action_request(&req_a2, t), Err(MaatError::Revoked)));
    }

    // ========================================
    // Scope atom validation on construction (M1)
    // ========================================

    #[test]
    fn invalid_scope_atom_rejected_on_build() {
        let kp = Keypair::generate();
        let agent = Keypair::generate();

        let result = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["FINANCE:PAYMENT!!!".into()]),
        )
        .build(&kp);

        assert!(matches!(result, Err(MaatError::InvalidScopeAtom(_))));
    }

    #[test]
    fn empty_scope_atom_rejected_on_build() {
        let kp = Keypair::generate();
        let agent = Keypair::generate();

        let result = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["".into()]),
        )
        .build(&kp);

        assert!(matches!(result, Err(MaatError::InvalidScopeAtom(_))));
    }

    // ========================================
    // Self-attestation enforcement (M5)
    // ========================================

    #[test]
    fn self_attestation_detected_in_receipt_verification() {
        let t = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();

        let deleg = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t)
        .not_after(t + 3600)
        .build(&principal)
        .unwrap();

        // Agent signs the receipt as executor — self-attestation!
        let receipt = Receipt::new(
            &agent,
            deleg.id.clone(),
            ObjectId([0x02; 32]),
            Action {
                scope_used: "test:action".into(),
                description: "test".into(),
                value: vec![],
            },
            Outcome::Success,
            None,
            vec![deleg.id.clone()],
        )
        .unwrap();

        let ctx = VerificationContext::new();
        let result = ctx.verify_receipt_for_delegation(&receipt, &[deleg]);
        assert!(matches!(result, Err(MaatError::SelfAttestation)));
    }

    // ========================================
    // Anchor future timestamp (S4)
    // ========================================

    #[test]
    fn anchor_created_in_future_rejected() {
        let t = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();

        let deleg = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t)
        .not_after(t + 3600)
        .build(&principal)
        .unwrap();

        // Create anchor with a timestamp 1 hour in the future
        let anchor = Anchor::builder(deleg.id.clone())
            .state_entries(vec![])
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .nonce(Nonce::random())
            .created_at(t + 3600) // future!
            .build(&agent)
            .unwrap();

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: deleg.clone(),
            delegation_chain: vec![deleg.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::AnchorInFuture)
        ));
    }

    // Helper to format bytes as hex
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}
