#[cfg(test)]
mod verify_tests {
    use maat::*;
    use maat::scope::ScopeExpr;
    use maat::verify::{ActionRequest, VerificationContext};

    /// Helper: create a root delegation and return (delegation, agent_keypair)
    fn make_root(scope: Vec<&str>, max_depth: u8, constraints: Vec<Constraint>) -> (Delegation, Keypair) {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(scope.into_iter().map(String::from).collect()),
        )
        .constraints(constraints)
        .not_before(t)
        .not_after(t + 3600)
        .max_depth(max_depth)
        .build(&p)
        .unwrap();

        (d, a)
    }

    /// Helper: create an anchor for a delegation
    fn make_anchor(agent: &Keypair, delegation_id: ObjectId) -> Anchor {
        Anchor::builder(delegation_id)
            .state_entries(vec![])
            .max_staleness(300)
            .contingency(Contingency::Abort)
            .build(agent)
            .unwrap()
    }

    // ========================================
    // Valid action requests
    // ========================================

    #[test]
    fn valid_simple_action_request() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        ctx.verify_action_request(&req, t).expect("should pass");
    }

    #[test]
    fn valid_action_request_descendant_scope() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action:sub".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        ctx.verify_action_request(&req, t).expect("descendant scope should pass");
    }

    // ========================================
    // Action scope violations
    // ========================================

    #[test]
    fn action_scope_outside_delegation_fails() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "admin:delete".into(), // not permitted
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::ActionScopeNotContained)
        ));
    }

    #[test]
    fn action_scope_parent_of_delegation_fails() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action:specific"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(), // parent, not child
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::ActionScopeNotContained)
        ));
    }

    // ========================================
    // Anchor-delegation binding
    // ========================================

    #[test]
    fn anchor_wrong_delegation_id_fails() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);
        // Anchor references a different delegation
        let anchor = Anchor::builder(ObjectId([0xFF; 32])).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::AnchorDelegationNotFound)
        ));
    }

    #[test]
    fn anchor_wrong_agent_fails() {
        let t = maat::types::now().unwrap();
        let (d, _a) = make_root(vec!["test:action"], 0, vec![]);
        // Anchor signed by a DIFFERENT agent
        let imposter = Keypair::generate();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&imposter).unwrap();

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::AnchorAgentMismatch)
        ));
    }

    // ========================================
    // Anchor freshness in verification
    // ========================================

    #[test]
    fn stale_anchor_fails_verification() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        // Verify 5+ minutes later when anchor is stale
        assert!(matches!(
            ctx.verify_action_request(&req, t + 301),
            Err(MaatError::AnchorTooStale)
        ));
    }

    #[test]
    fn anchor_freshness_constraint_violation() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::RequireAnchorFreshness { max_age_seconds: 60 }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        // Anchor with 300s staleness, but constraint requires 60s
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::AnchorFreshnessExceedsConstraint)
        ));
    }

    #[test]
    fn anchor_freshness_within_constraint_passes() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::RequireAnchorFreshness { max_age_seconds: 300 }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        ctx.verify_action_request(&req, t).expect("within constraint should pass");
    }

    // ========================================
    // Replay detection
    // ========================================

    #[test]
    fn replay_same_request_fails() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        ctx.verify_action_request(&req, t).expect("first pass");
        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::ReplayDetected)
        ));
    }

    #[test]
    fn different_anchors_not_replay() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);

        let mut ctx = VerificationContext::new();

        let anchor1 = make_anchor(&a, d.id.clone());
        let req1 = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor: anchor1,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        ctx.verify_action_request(&req1, t).expect("first ok");

        // New anchor = new nonce = not a replay
        let anchor2 = make_anchor(&a, d.id.clone());
        let req2 = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor: anchor2,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        ctx.verify_action_request(&req2, t).expect("second ok — different nonce");
    }

    // ========================================
    // Revocation in verification context
    // ========================================

    #[test]
    fn revoked_delegation_in_context_fails() {
        let t = maat::types::now().unwrap();
        let (d, a) = make_root(vec!["test:action"], 0, vec![]);
        let anchor = make_anchor(&a, d.id.clone());

        let mut ctx = VerificationContext::new();
        ctx.revoke_by_id(d.id.clone());

        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::Revoked)
        ));
    }

    #[test]
    fn revoked_parent_in_chain_fails() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();
        let a_pk = a.public_key.clone();
        let b_pk = b.public_key.clone();

        let root = Delegation::builder(a_pk, ScopeExpr::new(vec!["test".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b_pk, ScopeExpr::new(vec!["test".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        let anchor = make_anchor(&b, sub.id.clone());

        let mut ctx = VerificationContext::new();
        ctx.revoke_by_id(root.id.clone()); // revoke the ROOT

        let req = ActionRequest {
            delegation: sub.clone(),
            delegation_chain: vec![root.clone(), sub.clone()],
            anchor,
            action_scope: "test".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        // Should fail because root in chain is revoked
        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::Revoked)
        ));
    }

    // ========================================
    // Receipt verification via context
    // ========================================

    #[test]
    fn verify_receipt_through_context() {
        let executor = Keypair::generate();
        let did = ObjectId([0x01; 32]);
        let aid = ObjectId([0x02; 32]);

        let receipt = Receipt::new(
            &executor,
            did.clone(),
            aid,
            Action {
                scope_used: "test:action".into(),
                description: "test".into(),
                value: vec![],
            },
            Outcome::Success,
            None,
            vec![did],
        ).unwrap();

        let ctx = VerificationContext::new();
        ctx.verify_receipt(&receipt).expect("receipt should verify");
    }

    #[test]
    fn tampered_receipt_fails_context_verification() {
        let executor = Keypair::generate();
        let did = ObjectId([0x01; 32]);
        let aid = ObjectId([0x02; 32]);

        let mut receipt = Receipt::new(
            &executor,
            did.clone(),
            aid,
            Action {
                scope_used: "test:action".into(),
                description: "test".into(),
                value: vec![],
            },
            Outcome::Success,
            None,
            vec![did],
        ).unwrap();

        receipt.outcome = Outcome::Failure; // tamper

        let ctx = VerificationContext::new();
        assert!(matches!(
            ctx.verify_receipt(&receipt),
            Err(MaatError::InvalidSignature)
        ));
    }

    // ========================================
    // Constraint enforcement (M3)
    // ========================================

    #[test]
    fn domain_allow_constraint_passes_with_matching_domain() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::DomainAllow {
            domains: vec!["api.example.com".into()],
        }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        let anchor = make_anchor(&a, d.id.clone());
        let mut ctx = VerificationContext::new();

        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: Some("api.example.com".into()),
            value_claim: None,
            action_value: None,
        };

        ctx.verify_action_request(&req, t).expect("matching domain should pass");
    }

    #[test]
    fn domain_allow_constraint_fails_with_wrong_domain() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::DomainAllow {
            domains: vec!["api.example.com".into()],
        }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        let anchor = make_anchor(&a, d.id.clone());
        let mut ctx = VerificationContext::new();

        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: Some("evil.com".into()),
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::ConstraintViolated(_))
        ));
    }

    #[test]
    fn domain_allow_fails_closed_when_no_domain_provided() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::DomainAllow {
            domains: vec!["api.example.com".into()],
        }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        let anchor = make_anchor(&a, d.id.clone());
        let mut ctx = VerificationContext::new();

        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None, // no domain!
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::ConstraintViolated(_))
        ));
    }

    #[test]
    fn require_human_confirm_fails_closed() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::RequireHumanConfirm {
            threshold: "finance:payment".into(),
        }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        let anchor = make_anchor(&a, d.id.clone());
        let mut ctx = VerificationContext::new();

        let req = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };

        assert!(matches!(
            ctx.verify_action_request(&req, t),
            Err(MaatError::ConstraintViolated(_))
        ));
    }

    #[test]
    fn max_rate_constraint_enforced() {
        let t = maat::types::now().unwrap();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(
            a_pk,
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .constraints(vec![Constraint::MaxRate {
            count: 2,
            period_seconds: 3600,
        }])
        .not_before(t).not_after(t + 3600)
        .build(&p).unwrap();

        let mut ctx = VerificationContext::new();

        // First request — ok
        let anchor1 = make_anchor(&a, d.id.clone());
        let req1 = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor: anchor1,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        ctx.verify_action_request(&req1, t).expect("first ok");

        // Second request — ok (at limit)
        let anchor2 = make_anchor(&a, d.id.clone());
        let req2 = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor: anchor2,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        ctx.verify_action_request(&req2, t).expect("second ok");

        // Third request — exceeds rate
        let anchor3 = make_anchor(&a, d.id.clone());
        let req3 = ActionRequest {
            delegation: d.clone(),
            delegation_chain: vec![d.clone()],
            anchor: anchor3,
            action_scope: "test:action".into(),
            domain: None,
            value_claim: None,
            action_value: None,
        };
        assert!(matches!(
            ctx.verify_action_request(&req3, t),
            Err(MaatError::ConstraintViolated(_))
        ));
    }

    // ========================================
    // Revocation principal verification (M4)
    // ========================================

    #[test]
    fn revocation_with_matching_principal_succeeds() {
        let t = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();

        let deleg = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t).not_after(t + 3600)
        .build(&principal).unwrap();

        let rev = maat::revocation::Revocation::new(
            &principal,
            deleg.id.clone(),
            RevocationReason::Voluntary,
        ).unwrap();

        let mut ctx = VerificationContext::new();
        ctx.revoke(&rev, &deleg.principal).expect("matching principal should succeed");
        assert!(ctx.is_revoked(&deleg.id));
    }

    #[test]
    fn revocation_with_wrong_principal_fails() {
        let t = maat::types::now().unwrap();
        let principal = Keypair::generate();
        let agent = Keypair::generate();
        let imposter = Keypair::generate();

        let deleg = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t).not_after(t + 3600)
        .build(&principal).unwrap();

        // Imposter tries to revoke
        let rev = maat::revocation::Revocation::new(
            &imposter,
            deleg.id.clone(),
            RevocationReason::Voluntary,
        ).unwrap();

        let mut ctx = VerificationContext::new();
        let result = ctx.revoke(&rev, &deleg.principal);
        assert!(matches!(result, Err(MaatError::RevocationPrincipalMismatch)));
        assert!(!ctx.is_revoked(&deleg.id));
    }

    // ========================================
    // Nonce cache eviction (M2)
    // ========================================

    #[test]
    fn nonce_cache_evicts_expired_entries() {
        let mut ctx = VerificationContext::new();

        // Manually insert a nonce entry that expired at time 100
        let nonce_pair = ([0u8; 16], [1u8; 16]);
        ctx.seen_nonces.insert(nonce_pair, 100);

        assert!(ctx.seen_nonces.contains_key(&nonce_pair));

        // Prune at time 101 — entry should be evicted
        ctx.prune_expired_nonces(101);
        assert!(!ctx.seen_nonces.contains_key(&nonce_pair));
    }

    #[test]
    fn nonce_cache_retains_valid_entries() {
        let mut ctx = VerificationContext::new();

        let nonce_pair = ([0u8; 16], [1u8; 16]);
        ctx.seen_nonces.insert(nonce_pair, 200);

        // Prune at time 100 — entry still valid
        ctx.prune_expired_nonces(100);
        assert!(ctx.seen_nonces.contains_key(&nonce_pair));
    }
}
