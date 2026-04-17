#[cfg(test)]
mod delegation_tests {
    use maat::*;
    use maat::scope::ScopeExpr;

    fn no_revocations(_: &ObjectId) -> bool {
        false
    }

    fn ts() -> u64 { maat::types::now().unwrap() }

    // ========================================
    // Basic creation and signature
    // ========================================

    #[test]
    fn create_and_verify_basic_delegation() {
        let t = ts();
        let principal = Keypair::generate();
        let agent = Keypair::generate();

        let d = Delegation::builder(
            agent.public_key.clone(),
            ScopeExpr::new(vec!["test:action".into()]),
        )
        .not_before(t)
        .not_after(t + 3600)
        .build(&principal)
        .expect("should build");

        d.verify(t, &no_revocations).expect("should verify");
    }

    #[test]
    fn delegation_has_correct_version() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        assert_eq!(d.version, 0x01);
        assert_eq!(d.obj_type, 0x01);
    }

    #[test]
    fn delegation_id_is_nonzero_after_build() {
        let p = Keypair::generate();
        let a = Keypair::generate();
        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p)
            .unwrap();

        assert_ne!(d.id, ObjectId::zero());
    }

    #[test]
    fn delegation_nonce_is_unique() {
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();
        let a = Keypair::generate();

        let d1 = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p1)
            .unwrap();
        let d2 = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p2)
            .unwrap();

        assert_ne!(d1.nonce, d2.nonce);
    }

    #[test]
    fn delegation_ids_differ_for_different_nonces() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        // Same params, but nonces are random so IDs should differ
        let d1 = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p);
        // Need a new principal since keypair is consumed
        let p2 = Keypair::generate();
        let d2 = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p2);

        assert_ne!(d1.unwrap().id, d2.unwrap().id);
    }

    // ========================================
    // Signature tampering
    // ========================================

    #[test]
    fn tampered_scope_fails_verification() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let mut d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["test:read".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        // Tamper with the scope after signing
        d.scope = ScopeExpr::new(vec!["test:admin".into()]);

        let result = d.verify(t, &no_revocations);
        assert!(matches!(result, Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_not_after_fails_verification() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let mut d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        // Extend the expiry after signing
        d.not_after = t + 999999;

        let result = d.verify(t, &no_revocations);
        assert!(matches!(result, Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_agent_fails_verification() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let fake = Keypair::generate();

        let mut d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        // Swap the agent
        d.agent = fake.public_key;

        let result = d.verify(t, &no_revocations);
        assert!(matches!(result, Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn wrong_key_signature_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let wrong_key = Keypair::generate();

        let mut d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        // Replace principal with a different key (but keep the original signature)
        d.principal = wrong_key.public_key;

        let result = d.verify(t, &no_revocations);
        assert!(matches!(result, Err(MaatError::InvalidSignature)));
    }

    // ========================================
    // Temporal enforcement
    // ========================================

    #[test]
    fn delegation_valid_at_not_before() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        d.verify(t, &no_revocations).expect("valid at not_before boundary");
    }

    #[test]
    fn delegation_valid_at_not_after() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        d.verify(t + 3600, &no_revocations).expect("valid at not_after boundary");
    }

    #[test]
    fn delegation_expired_one_second_after() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        let result = d.verify(t + 3601, &no_revocations);
        assert!(matches!(result, Err(MaatError::DelegationExpired)));
    }

    #[test]
    fn delegation_not_yet_active() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t + 100)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        let result = d.verify(t, &no_revocations);
        assert!(matches!(result, Err(MaatError::DelegationNotYetActive)));
    }

    #[test]
    fn delegation_very_short_lifetime() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 1) // 1 second lifetime
            .build(&p)
            .unwrap();

        d.verify(t, &no_revocations).expect("valid at start");
        d.verify(t + 1, &no_revocations).expect("valid at end");
        assert!(matches!(d.verify(t + 2, &no_revocations), Err(MaatError::DelegationExpired)));
    }

    // ========================================
    // Revocation
    // ========================================

    #[test]
    fn revoked_delegation_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        let revoked_id = d.id.clone();
        let is_revoked = move |id: &ObjectId| *id == revoked_id;

        let result = d.verify(t, &is_revoked);
        assert!(matches!(result, Err(MaatError::Revoked)));
    }

    #[test]
    fn non_revoked_delegation_passes() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t)
            .not_after(t + 3600)
            .build(&p)
            .unwrap();

        // Revoke a DIFFERENT id
        let other_id = ObjectId([0xAA; 32]);
        let is_revoked = move |id: &ObjectId| *id == other_id;

        d.verify(t, &is_revoked).expect("not revoked, should pass");
    }

    // ========================================
    // Delegation chains: scope attenuation
    // ========================================

    #[test]
    fn valid_sub_delegation_narrower_scope() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["finance".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["finance:payment".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t, &no_revocations).expect("narrower scope should pass");
    }

    #[test]
    fn sub_delegation_wider_scope_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["finance:payment".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["finance".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ScopeNotContained)));
    }

    #[test]
    fn sub_delegation_disjoint_scope_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["finance".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["travel".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ScopeNotContained)));
    }

    #[test]
    fn sub_delegation_equal_scope_passes() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["finance:payment".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["finance:payment".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t, &no_revocations).expect("equal scope should pass");
    }

    // ========================================
    // Delegation chains: depth limits
    // ========================================

    #[test]
    fn max_depth_zero_blocks_sub_delegation() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::MaxDepthExceeded)));
    }

    #[test]
    fn max_depth_1_allows_one_sub_delegation() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t, &no_revocations).expect("depth 1->0 should work");
    }

    #[test]
    fn three_level_chain_depth_2() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();
        let c = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(2)
            .build(&p).unwrap();

        let mid = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        let leaf = Delegation::builder(c.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(mid.id.clone(), vec![root.clone(), mid.clone()])
            .build(&b).unwrap();

        leaf.verify(t, &no_revocations).expect("3-level chain should work");
    }

    #[test]
    fn sub_depth_not_less_than_parent_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(2)
            .build(&p).unwrap();

        // Sub tries to keep same max_depth as parent
        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(2) // same as parent!
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::MaxDepthExceeded)));
    }

    // ========================================
    // Delegation chains: temporal containment
    // ========================================

    #[test]
    fn sub_delegation_wider_time_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 7200) // exceeds parent
            .max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::TemporalBoundsExceedParent)));
    }

    #[test]
    fn sub_delegation_earlier_start_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t + 100).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t) // earlier than parent!
            .not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t + 100, &no_revocations), Err(MaatError::TemporalBoundsExceedParent)));
    }

    #[test]
    fn sub_delegation_narrower_time_passes() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t + 100).not_after(t + 1800) // narrower
            .max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t + 100, &no_revocations).expect("narrower time should pass");
    }

    // ========================================
    // Delegation chains: principal/agent chaining
    // ========================================

    #[test]
    fn chain_mismatch_wrong_principal() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();
        let wrong = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        // Sub-delegation signed by `wrong`, not `a` (the root's agent)
        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&wrong).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ChainMismatch)));
    }

    // ========================================
    // Delegation chains: constraint inheritance
    // ========================================

    #[test]
    fn constraint_dropped_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![]) // dropped!
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ConstraintNotInherited)));
    }

    #[test]
    fn constraint_relaxed_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 50000, decimals: 2 }]) // higher!
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ConstraintNotInherited)));
    }

    #[test]
    fn constraint_tightened_passes() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 5000, decimals: 2 }]) // stricter
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t, &no_revocations).expect("tighter constraint should pass");
    }

    #[test]
    fn constraint_equal_passes() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 }]) // same
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t, &no_revocations).expect("equal constraint should pass");
    }

    #[test]
    fn constraint_additional_in_child_passes() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![
                Constraint::MaxValue { currency: "USD".into(), amount: 10000, decimals: 2 },
                Constraint::MaxRate { count: 1, period_seconds: 3600 }, // extra constraint
            ])
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        sub.verify(t, &no_revocations).expect("extra constraints should pass");
    }

    #[test]
    fn domain_allow_relaxed_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::DomainAllow { domains: vec!["api.example.com".into()] }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::DomainAllow {
                domains: vec!["api.example.com".into(), "evil.com".into()], // added a domain!
            }])
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ConstraintNotInherited)));
    }

    #[test]
    fn freshness_constraint_relaxed_fails() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::RequireAnchorFreshness { max_age_seconds: 300 }])
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .constraints(vec![Constraint::RequireAnchorFreshness { max_age_seconds: 600 }]) // relaxed!
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        assert!(matches!(sub.verify(t, &no_revocations), Err(MaatError::ConstraintNotInherited)));
    }

    // ========================================
    // Delegation chains: revocation cascades
    // ========================================

    #[test]
    fn revoking_root_invalidates_sub_delegation() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let b = Keypair::generate();

        let root = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(1)
            .build(&p).unwrap();

        let sub = Delegation::builder(b.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .not_before(t).not_after(t + 3600).max_depth(0)
            .parent(root.id.clone(), vec![root.clone()])
            .build(&a).unwrap();

        // Revoke the ROOT
        let root_id = root.id.clone();
        let is_revoked = move |id: &ObjectId| *id == root_id;

        // Sub-delegation should fail because its parent is revoked
        assert!(matches!(sub.verify(t, &is_revoked), Err(MaatError::Revoked)));
    }

    // ========================================
    // Metadata
    // ========================================

    #[test]
    fn delegation_with_metadata() {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();

        let mut meta = Metadata::new();
        meta.insert("purpose".into(), "flight booking".into());
        meta.insert("request_id".into(), "req-123".into());

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["travel".into()]))
            .not_before(t).not_after(t + 3600)
            .metadata(meta.clone())
            .build(&p).unwrap();

        d.verify(t, &no_revocations).expect("metadata should not affect verification");
        assert_eq!(d.metadata.get("purpose").unwrap(), "flight booking");
    }
}
