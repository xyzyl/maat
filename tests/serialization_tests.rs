#[cfg(test)]
mod serialization_tests {
    use maat::*;
    use maat::scope::ScopeExpr;
    use maat::revocation::Revocation;
    use maat::serialize::*;

    // ========================================
    // Delegation JSON roundtrips
    // ========================================

    #[test]
    fn delegation_json_roundtrip_basic() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["test:action".into()]))
            .build(&p).unwrap();

        let json = serde_json::to_string(&d).unwrap();
        let parsed: Delegation = serde_json::from_str(&json).unwrap();

        assert_eq!(d.id, parsed.id);
        assert_eq!(d.scope, parsed.scope);
        assert_eq!(d.principal, parsed.principal);
        assert_eq!(d.agent, parsed.agent);
        parsed.verify_signature().expect("sig valid after roundtrip");
    }

    #[test]
    fn delegation_json_roundtrip_with_constraints() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["finance".into()]))
            .constraints(vec![
                Constraint::MaxValue { currency: "USD".into(), amount: 50000, decimals: 2 },
                Constraint::MaxRate { count: 10, period_seconds: 3600 },
                Constraint::DomainAllow { domains: vec!["api.example.com".into()] },
                Constraint::RequireAnchorFreshness { max_age_seconds: 120 },
            ])
            .build(&p).unwrap();

        let json = serde_json::to_string_pretty(&d).unwrap();
        let parsed: Delegation = serde_json::from_str(&json).unwrap();

        assert_eq!(d.constraints, parsed.constraints);
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn delegation_json_roundtrip_with_deny() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(
            a.public_key.clone(),
            ScopeExpr::with_deny(
                vec!["finance".into()],
                vec!["finance:payment:execute".into()],
            ),
        )
        .build(&p).unwrap();

        let json = serde_json::to_string(&d).unwrap();
        let parsed: Delegation = serde_json::from_str(&json).unwrap();

        assert_eq!(d.scope, parsed.scope);
        assert_eq!(parsed.scope.deny, vec!["finance:payment:execute".to_string()]);
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn delegation_json_roundtrip_with_metadata() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let mut meta = Metadata::new();
        meta.insert("key1".into(), "value1".into());
        meta.insert("key2".into(), "value2".into());

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .metadata(meta)
            .build(&p).unwrap();

        let json = serde_json::to_string(&d).unwrap();
        let parsed: Delegation = serde_json::from_str(&json).unwrap();

        assert_eq!(d.metadata, parsed.metadata);
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn delegation_json_roundtrip_with_parent() {
        let t = maat::types::now().unwrap();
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

        let json = serde_json::to_string(&sub).unwrap();
        let parsed: Delegation = serde_json::from_str(&json).unwrap();

        assert_eq!(sub.parent_id, parsed.parent_id);
        assert!(parsed.parent_chain.is_some());
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn delegation_json_no_parent_fields_when_root() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p).unwrap();

        let json = serde_json::to_string(&d).unwrap();
        assert!(!json.contains("parent_id"));
        assert!(!json.contains("parent_chain"));
    }

    // ========================================
    // Anchor JSON roundtrips
    // ========================================

    #[test]
    fn anchor_json_roundtrip_basic() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p).unwrap();

        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();

        let json = serde_json::to_string(&anchor).unwrap();
        let parsed: Anchor = serde_json::from_str(&json).unwrap();

        assert_eq!(anchor.id, parsed.id);
        assert_eq!(anchor.delegation_id, parsed.delegation_id);
        assert_eq!(anchor.max_staleness, parsed.max_staleness);
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn anchor_json_roundtrip_with_state_entries() {
        let a = Keypair::generate();
        let h = maat::crypto::sha256(b"test data");

        let anchor = Anchor::builder(ObjectId([0x01; 32])).state_entries(vec![StateEntry {
                source_uri: "https://api.test.com/state".into(),
                state_hash: h.to_vec(),
                hash_alg: HashAlgorithm::Sha256,
                label: "test_state".into(),
            }]).max_staleness(120).contingency(Contingency::Retry,).build(&a).unwrap();

        let json = serde_json::to_string(&anchor).unwrap();
        let parsed: Anchor = serde_json::from_str(&json).unwrap();

        assert_eq!(anchor.state_entries.len(), parsed.state_entries.len());
        assert_eq!(anchor.state_entries[0].source_uri, parsed.state_entries[0].source_uri);
        assert_eq!(anchor.state_entries[0].state_hash, parsed.state_entries[0].state_hash);
        parsed.verify_signature().expect("sig valid");
    }

    // ========================================
    // Receipt JSON roundtrips
    // ========================================

    #[test]
    fn receipt_json_roundtrip_success() {
        let executor = Keypair::generate();
        let r = Receipt::new(
            &executor,
            ObjectId([0x01; 32]),
            ObjectId([0x02; 32]),
            Action { scope_used: "test:action".into(), description: "op".into(), value: vec![0xAB, 0xCD] },
            Outcome::Success,
            None,
            vec![ObjectId([0x01; 32])],
        ).unwrap();

        let json = serde_json::to_string(&r).unwrap();
        let parsed: Receipt = serde_json::from_str(&json).unwrap();

        assert_eq!(r.id, parsed.id);
        assert_eq!(r.outcome, parsed.outcome);
        assert_eq!(r.action.scope_used, parsed.action.scope_used);
        assert_eq!(r.action.value, parsed.action.value);
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn receipt_json_roundtrip_failure_with_detail() {
        let executor = Keypair::generate();
        let r = Receipt::new(
            &executor,
            ObjectId([0x01; 32]),
            ObjectId([0x02; 32]),
            Action { scope_used: "test:action".into(), description: "op".into(), value: vec![] },
            Outcome::Failure,
            Some("rate_limited".into()),
            vec![ObjectId([0x01; 32])],
        ).unwrap();

        let json = serde_json::to_string(&r).unwrap();
        let parsed: Receipt = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.outcome, Outcome::Failure);
        assert_eq!(parsed.outcome_detail.as_deref(), Some("rate_limited"));
        parsed.verify_signature().expect("sig valid");
    }

    #[test]
    fn receipt_json_no_outcome_detail_when_none() {
        let executor = Keypair::generate();
        let r = Receipt::new(
            &executor,
            ObjectId([0x01; 32]),
            ObjectId([0x02; 32]),
            Action { scope_used: "x".into(), description: "y".into(), value: vec![] },
            Outcome::Success,
            None,
            vec![ObjectId([0x01; 32])],
        ).unwrap();

        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("outcome_detail"));
    }

    // ========================================
    // Revocation JSON roundtrips
    // ========================================

    #[test]
    fn revocation_json_roundtrip() {
        let principal = Keypair::generate();
        let rev = Revocation::new(&principal, ObjectId([0x42; 32]), RevocationReason::KeyCompromise).unwrap();

        let json = serde_json::to_string(&rev).unwrap();
        let parsed: Revocation = serde_json::from_str(&json).unwrap();

        assert_eq!(rev.id, parsed.id);
        assert_eq!(rev.delegation_id, parsed.delegation_id);
        assert_eq!(rev.reason, parsed.reason);
        parsed.verify_signature().expect("sig valid");
    }

    // ========================================
    // Canonical bytes determinism
    // ========================================

    #[test]
    fn canonical_delegation_bytes_deterministic() {
        let p = Keypair::generate();
        let a = Keypair::generate();

        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["test:action".into()]))
            .build(&p).unwrap();

        let bytes1 = canonical_delegation_bytes(&d);
        let bytes2 = canonical_delegation_bytes(&d);

        assert_eq!(bytes1, bytes2, "canonical bytes must be deterministic");
    }

    #[test]
    fn canonical_anchor_bytes_deterministic() {
        let a = Keypair::generate();
        let anchor = Anchor::builder(ObjectId([0x01; 32])).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();

        let bytes1 = canonical_anchor_bytes(&anchor);
        let bytes2 = canonical_anchor_bytes(&anchor);

        assert_eq!(bytes1, bytes2);
    }

    #[test]
    fn canonical_receipt_bytes_deterministic() {
        let executor = Keypair::generate();
        let r = Receipt::new(
            &executor,
            ObjectId([0x01; 32]),
            ObjectId([0x02; 32]),
            Action { scope_used: "x".into(), description: "y".into(), value: vec![] },
            Outcome::Success, None,
            vec![ObjectId([0x01; 32])],
        ).unwrap();

        let bytes1 = canonical_receipt_bytes(&r);
        let bytes2 = canonical_receipt_bytes(&r);

        assert_eq!(bytes1, bytes2);
    }

    #[test]
    fn canonical_revocation_bytes_deterministic() {
        let p = Keypair::generate();
        let rev = Revocation::new(&p, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();

        let bytes1 = canonical_revocation_bytes(&rev);
        let bytes2 = canonical_revocation_bytes(&rev);

        assert_eq!(bytes1, bytes2);
    }

    // ========================================
    // Version and type bytes in canonical form
    // (No MAGIC prefix — per spec Appendix A, C4)
    // ========================================

    #[test]
    fn canonical_delegation_version_and_type() {
        let p = Keypair::generate();
        let a = Keypair::generate();
        let d = Delegation::builder(a.public_key.clone(), ScopeExpr::new(vec!["x".into()]))
            .build(&p).unwrap();
        let bytes = canonical_delegation_bytes(&d);
        assert_eq!(bytes[0], 0x01); // version
        assert_eq!(bytes[1], 0x01); // type: delegation
    }

    #[test]
    fn canonical_anchor_version_and_type() {
        let a = Keypair::generate();
        let anchor = Anchor::builder(ObjectId([0x01; 32])).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        let bytes = canonical_anchor_bytes(&anchor);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1], 0x02); // type: anchor
    }

    #[test]
    fn canonical_receipt_version_and_type() {
        let e = Keypair::generate();
        let r = Receipt::new(&e, ObjectId([0x01; 32]), ObjectId([0x02; 32]),
            Action { scope_used: "x".into(), description: "y".into(), value: vec![] },
            Outcome::Success, None, vec![ObjectId([0x01; 32])]).unwrap();
        let bytes = canonical_receipt_bytes(&r);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1], 0x03); // type: receipt
    }

    #[test]
    fn canonical_revocation_version_and_type() {
        let p = Keypair::generate();
        let rev = Revocation::new(&p, ObjectId([0x01; 32]), RevocationReason::Voluntary).unwrap();
        let bytes = canonical_revocation_bytes(&rev);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1], 0x04); // type: revocation
    }
}
