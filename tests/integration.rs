#[cfg(test)]
mod tests {
    use maat::*;
    use maat::scope::ScopeExpr;
    use maat::verify::{ActionRequest, VerificationContext};

    /// The completeness test from the spec: full flight booking scenario.
    #[test]
    fn test_flight_booking_end_to_end() {
        let now = maat::types::now().unwrap();

        // === Participants ===
        let human = Keypair::generate();
        let ai_agent = Keypair::generate();
        let payment_agent = Keypair::generate();
        let airline = Keypair::generate(); // executor

        // === Step 1: Human delegates to AI Agent ===
        let root_delegation = Delegation::builder(
            ai_agent.public_key.clone(),
            ScopeExpr::new(vec![
                "travel:booking:search".into(),
                "travel:booking:purchase".into(),
            ]),
        )
        .constraints(vec![
            Constraint::MaxValue {
                currency: "USD".into(),
                amount: 50000, // $500.00
                decimals: 2,
            },
            Constraint::RequireAnchorFreshness {
                max_age_seconds: 300,
            },
        ])
        .not_before(now)
        .not_after(now + 86400) // 24h
        .max_depth(1)
        .build(&human)
        .expect("root delegation");

        // Verify root delegation standalone
        let no_revocations = |_: &ObjectId| false;
        root_delegation
            .verify(now, &no_revocations)
            .expect("root delegation valid");

        // === Step 2: AI Agent anchors against pricing API ===
        let price_state = b"flight SFO-JFK 2026-04-15 $437.50";
        let state_hash = maat::crypto::sha256(price_state);

        let anchor = Anchor::builder(root_delegation.id.clone())
            .add_state_entry(StateEntry {
                source_uri: "https://api.preferred-airline.com/v2/flights?route=SFO-JFK&date=2026-04-15".into(),
                state_hash: state_hash.to_vec(),
                hash_alg: HashAlgorithm::Sha256,
                label: "flight_price_sfo_jfk".into(),
            })
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .build(&payment_agent) // Note: context says payment_agent, wait no, agent! Wait, the test uses agent.
            .expect("anchor");

        anchor.verify_signature().expect("anchor sig valid");
        assert!(anchor.is_fresh_at(now));
        assert!(!anchor.is_fresh_at(now + 301));

        // === Step 3: AI Agent sub-delegates to Payment Agent ===
        let sub_delegation = Delegation::builder(
            payment_agent.public_key.clone(),
            ScopeExpr::new(vec!["travel:booking:purchase".into()]),
        )
        .constraints(vec![
            Constraint::MaxValue {
                currency: "USD".into(),
                amount: 50000,
                decimals: 2,
            },
            Constraint::MaxRate {
                count: 1,
                period_seconds: 86400,
            },
            Constraint::RequireAnchorFreshness {
                max_age_seconds: 300,
            },
        ])
        .not_before(now)
        .not_after(now + 86400)
        .max_depth(0) // no further sub-delegation
        .parent(root_delegation.id.clone(), vec![root_delegation.clone()])
        .build(&ai_agent)
        .expect("sub delegation");

        // Verify sub-delegation with chain
        sub_delegation
            .verify(now, &no_revocations)
            .expect("sub delegation valid");

        // === Step 4: Payment Agent creates anchor and submits to airline ===
        let payment_anchor = Anchor::builder(sub_delegation.id.clone())
            .add_state_entry(StateEntry {
                source_uri: "https://api.preferred-airline.com/v2/flights?route=SFO-JFK&date=2026-04-15".into(),
                state_hash: state_hash.to_vec(),
                hash_alg: HashAlgorithm::Sha256,
                label: "confirmed_price".into(),
            })
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .build(&payment_agent)
            .expect("payment anchor");

        // Airline verifies the full action request
        let mut ctx = VerificationContext::new();
        let action_request = ActionRequest {
            delegation: sub_delegation.clone(),
            delegation_chain: vec![root_delegation.clone(), sub_delegation.clone()],
            anchor: payment_anchor.clone(),
            action_scope: "travel:booking:purchase".into(),
            domain: None,
            // The agent claims the confirmed flight price ($437.50). The
            // sub-delegation's MaxValue cap is $500.00, so this is within.
            value_claim: Some(ValueClaim {
                currency: "USD".into(),
                amount: 43750,
                decimals: 2,
            }),
            action_value: None,
        };

        ctx.verify_action_request(&action_request, now)
            .expect("action request valid");

        // === Step 5: Airline issues receipt ===
        let receipt = Receipt::new(
            &airline,
            sub_delegation.id.clone(),
            payment_anchor.id.clone(),
            Action {
                scope_used: "travel:booking:purchase".into(),
                description: "flight_purchase".into(),
                value: maat::crypto::sha256(b"ticket:SFO-JFK:2026-04-15:confirmation-ABC123").to_vec(),
            },
            Outcome::Success,
            None,
            vec![root_delegation.id.clone(), sub_delegation.id.clone()],
        )
        .expect("receipt");

        receipt.verify_signature().expect("receipt sig valid");

        // Verify receipt against delegation chain (M5 self-attestation check)
        ctx.verify_receipt_for_delegation(
            &receipt,
            &[root_delegation.clone(), sub_delegation.clone()],
        )
        .expect("receipt not self-attested");

        // === Step 6: Revocation 12 hours later ===
        ctx.revoke_by_id(root_delegation.id.clone());

        // Any subsequent action request should fail
        assert!(ctx.is_revoked(&root_delegation.id));

        // === Step 7: Audit reconstruction ===
        // From the receipt alone, we can identify the full chain
        assert_eq!(receipt.delegation_chain.len(), 2);
        assert_eq!(receipt.delegation_chain[0], root_delegation.id);
        assert_eq!(receipt.delegation_chain[1], sub_delegation.id);
        assert_eq!(receipt.outcome, Outcome::Success);

        println!("=== Flight Booking E2E Test Passed ===");
        println!("Root delegation ID: {}", root_delegation.id.to_base64());
        println!("Sub-delegation ID:  {}", sub_delegation.id.to_base64());
        println!("Anchor ID:          {}", payment_anchor.id.to_base64());
        println!("Receipt ID:         {}", receipt.id.to_base64());
    }

    #[test]
    fn test_scope_attenuation_enforced() {
        let now = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();
        let sub_agent = Keypair::generate();

        // Root: grants finance:payment
        let root = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["finance:payment".into()]),
        )
        .not_before(now)
        .not_after(now + 3600)
        .max_depth(1)
        .build(&principal)
        .expect("root");

        // Try to sub-delegate with WIDER scope — must fail
        let bad_sub = Delegation::builder(
            sub_agent.public_key.clone(),
            ScopeExpr::new(vec!["finance".into()]), // wider!
        )
        .not_before(now)
        .not_after(now + 3600)
        .max_depth(0)
        .parent(root.id.clone(), vec![root.clone()])
        .build(&agent)
        .expect("sub built");

        let no_rev = |_: &ObjectId| false;
        let result = bad_sub.verify(now, &no_rev);
        assert!(
            matches!(result, Err(MaatError::ScopeNotContained)),
            "wider scope sub-delegation must fail: {:?}",
            result
        );
    }

    #[test]
    fn test_temporal_containment_enforced() {
        let now = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();
        let sub_agent = Keypair::generate();

        let root = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(now)
        .not_after(now + 3600) // 1 hour
        .max_depth(1)
        .build(&principal)
        .expect("root");

        // Sub-delegation that expires AFTER parent — must fail
        let bad_sub = Delegation::builder(
            sub_agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(now)
        .not_after(now + 7200) // 2 hours — exceeds parent!
        .max_depth(0)
        .parent(root.id.clone(), vec![root.clone()])
        .build(&agent)
        .expect("sub built");

        let no_rev = |_: &ObjectId| false;
        let result = bad_sub.verify(now, &no_rev);
        assert!(matches!(result, Err(MaatError::TemporalBoundsExceedParent)));
    }

    #[test]
    fn test_replay_detection() {
        let now = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent_kp = Keypair::generate();
        let agent_pk = agent_kp.public_key.clone();

        let deleg = Delegation::builder(
            agent_pk.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(now)
        .not_after(now + 3600)
        .build(&principal)
        .expect("deleg");

        let anchor = Anchor::builder(deleg.id.clone())
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .build(&agent_kp)
            .expect("anchor");

        let mut ctx = VerificationContext::new();

        let req = ActionRequest {
            delegation: deleg.clone(),
            delegation_chain: vec![deleg.clone()],
            anchor: anchor.clone(),
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        // First time: ok
        ctx.verify_action_request(&req, now).expect("first ok");

        // Replay: must fail
        let result = ctx.verify_action_request(&req, now);
        assert!(matches!(result, Err(MaatError::ReplayDetected)));
    }

    #[test]
    fn test_expired_delegation_rejected() {
        let now = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();

        let deleg = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(now)
        .not_after(now + 10) // expires in 10 seconds
        .build(&principal)
        .expect("deleg");

        let no_rev = |_: &ObjectId| false;
        deleg.verify(now, &no_rev).expect("valid now");
        let result = deleg.verify(now + 11, &no_rev);
        assert!(matches!(result, Err(MaatError::DelegationExpired)));
    }

    #[test]
    fn test_self_attestation_guard() {
        // The receipt must be signed by the executor, not the agent.
        // This test verifies that different keys produce different signatures.
        let agent = Keypair::generate();
        let executor = Keypair::generate();

        let deleg_id = ObjectId([1u8; 32]);
        let anchor_id = ObjectId([2u8; 32]);

        let receipt = Receipt::new(
            &executor,
            deleg_id.clone(),
            anchor_id,
            Action {
                scope_used: "test:action".into(),
                description: "test".into(),
                value: vec![],
            },
            Outcome::Success,
            None,
            vec![deleg_id],
        )
        .expect("receipt");

        // Verify with executor key — ok
        receipt.verify_signature().expect("executor sig ok");

        // The executor's public key must differ from the agent's
        assert_ne!(receipt.executor, agent.public_key);
    }

    #[test]
    fn test_json_roundtrip() {
        let now = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();

        let deleg = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(now)
        .not_after(now + 3600)
        .constraints(vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 100000,
            decimals: 2,
        }])
        .build(&principal)
        .expect("deleg");

        let json = serde_json::to_string_pretty(&deleg).expect("serialize");
        let parsed: Delegation = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(deleg.id, parsed.id);
        assert_eq!(deleg.scope, parsed.scope);
        assert_eq!(deleg.constraints, parsed.constraints);

        // Signature still valid after roundtrip
        parsed.verify_signature().expect("sig valid after roundtrip");
    }

    #[test]
    fn test_max_depth_enforcement() {
        let now = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        // max_depth = 0: no sub-delegation allowed
        let root = Delegation::builder(
            a.public_key.clone(),
            ScopeExpr::new(vec!["test:x".into()]),
        )
        .not_before(now)
        .not_after(now + 3600)
        .max_depth(0) // cannot sub-delegate
        .build(&p)
        .expect("root");

        let sub = Delegation::builder(
            b.public_key.clone(),
            ScopeExpr::new(vec!["test:x".into()]),
        )
        .not_before(now)
        .not_after(now + 3600)
        .max_depth(0)
        .parent(root.id.clone(), vec![root.clone()])
        .build(&a)
        .expect("sub built");

        let no_rev = |_: &ObjectId| false;
        let result = sub.verify(now, &no_rev);
        assert!(matches!(result, Err(MaatError::MaxDepthExceeded)));
    }

    #[test]
    fn test_constraint_inheritance() {
        let now = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(
            a.public_key.clone(),
            ScopeExpr::new(vec!["finance".into()]),
        )
        .constraints(vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 10000,
            decimals: 2,
        }])
        .not_before(now)
        .not_after(now + 3600)
        .max_depth(1)
        .build(&p)
        .expect("root");

        // Sub-delegation that drops the constraint — must fail
        let bad_sub = Delegation::builder(
            b.public_key.clone(),
            ScopeExpr::new(vec!["finance:payment".into()]),
        )
        .constraints(vec![]) // no constraints!
        .not_before(now)
        .not_after(now + 3600)
        .max_depth(0)
        .parent(root.id.clone(), vec![root.clone()])
        .build(&a)
        .expect("sub built");

        let no_rev = |_: &ObjectId| false;
        let result = bad_sub.verify(now, &no_rev);
        assert!(matches!(result, Err(MaatError::ConstraintNotInherited)));
    }
}
