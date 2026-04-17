#[cfg(test)]
mod anchor_tests {
    use maat::*;
    use maat::scope::ScopeExpr;

    fn ts() -> u64 {
        maat::types::now().unwrap()
    }

    fn make_delegation() -> (Delegation, Keypair) {
        let t = ts();
        let p = Keypair::generate();
        let a = Keypair::generate();
        let a_pk = a.public_key.clone();

        let d = Delegation::builder(a_pk, ScopeExpr::new(vec!["test:action".into()]))
            .principal(p.public_key.clone())
            .not_before(t).not_after(t + 3600)
            .build(&p).unwrap();
        (d, a)
    }

    // ========================================
    // Basic creation and signature
    // ========================================

    #[test]
    fn create_and_verify_basic_anchor() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        anchor.verify_signature().expect("valid signature");
    }

    #[test]
    fn anchor_has_correct_type() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert_eq!(anchor.version, 0x01);
        assert_eq!(anchor.obj_type, 0x02);
    }

    #[test]
    fn anchor_id_is_nonzero() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert_ne!(anchor.id, ObjectId::zero());
    }

    #[test]
    fn anchor_unique_ids() {
        let (d, a) = make_delegation();
        let a1 = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        let a2 = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert_ne!(a1.id, a2.id); // different nonces
    }

    // ========================================
    // Signature tampering
    // ========================================

    #[test]
    fn tampered_delegation_id_fails() {
        let (d, a) = make_delegation();
        let mut anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        anchor.delegation_id = ObjectId([0xFF; 32]);
        assert!(matches!(anchor.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_max_staleness_fails() {
        let (d, a) = make_delegation();
        let mut anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        anchor.max_staleness = 999999;
        assert!(matches!(anchor.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    #[test]
    fn tampered_contingency_fails() {
        let (d, a) = make_delegation();
        let mut anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        anchor.contingency = Contingency::Escalate;
        assert!(matches!(anchor.verify_signature(), Err(MaatError::InvalidSignature)));
    }

    // ========================================
    // Freshness
    // ========================================

    #[test]
    fn fresh_at_creation_time() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert!(anchor.is_fresh_at(anchor.created_at));
    }

    #[test]
    fn fresh_within_window() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert!(anchor.is_fresh_at(anchor.created_at + 299));
    }

    #[test]
    fn fresh_at_exact_boundary() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert!(anchor.is_fresh_at(anchor.created_at + 300));
    }

    #[test]
    fn stale_one_second_after_window() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert!(!anchor.is_fresh_at(anchor.created_at + 301));
    }

    #[test]
    fn zero_staleness_only_fresh_at_creation() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(0).contingency(Contingency::Abort).build(&a).unwrap();
        assert!(anchor.is_fresh_at(anchor.created_at));
        assert!(!anchor.is_fresh_at(anchor.created_at + 1));
    }

    #[test]
    fn very_large_staleness_window() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(86400).contingency(Contingency::Abort).build(&a).unwrap();
        assert!(anchor.is_fresh_at(anchor.created_at + 86000));
    }

    // ========================================
    // State entries
    // ========================================

    #[test]
    fn anchor_with_single_state_entry() {
        let (d, a) = make_delegation();
        let hash = maat::crypto::sha256(b"some state data");
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![StateEntry {
                source_uri: "https://api.example.com/data".into(),
                state_hash: hash.to_vec(),
                hash_alg: HashAlgorithm::Sha256,
                label: "test_state".into(),
            }]).max_staleness(300).contingency(Contingency::Abort,).build(&a).unwrap();

        anchor.verify_signature().expect("valid with state entry");
        assert_eq!(anchor.state_entries.len(), 1);
    }

    #[test]
    fn anchor_with_multiple_state_entries() {
        let (d, a) = make_delegation();
        let h1 = maat::crypto::sha256(b"state 1");
        let h2 = maat::crypto::sha256(b"state 2");
        let h3 = maat::crypto::sha256(b"state 3");

        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![
                StateEntry { source_uri: "https://a.com".into(), state_hash: h1.to_vec(), hash_alg: HashAlgorithm::Sha256, label: "s1".into() },
                StateEntry { source_uri: "https://b.com".into(), state_hash: h2.to_vec(), hash_alg: HashAlgorithm::Sha256, label: "s2".into() },
                StateEntry { source_uri: "https://c.com".into(), state_hash: h3.to_vec(), hash_alg: HashAlgorithm::Sha256, label: "s3".into() },
            ]).max_staleness(300).contingency(Contingency::Abort,).build(&a).unwrap();

        anchor.verify_signature().expect("valid with multiple entries");
        assert_eq!(anchor.state_entries.len(), 3);
    }

    #[test]
    fn anchor_with_empty_state_entries() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Retry).build(&a).unwrap();
        anchor.verify_signature().expect("valid with no state entries");
        assert!(anchor.state_entries.is_empty());
    }

    // ========================================
    // Contingency values
    // ========================================

    #[test]
    fn contingency_abort() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Abort).build(&a).unwrap();
        assert_eq!(anchor.contingency, Contingency::Abort);
    }

    #[test]
    fn contingency_retry() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Retry).build(&a).unwrap();
        assert_eq!(anchor.contingency, Contingency::Retry);
    }

    #[test]
    fn contingency_escalate() {
        let (d, a) = make_delegation();
        let anchor = Anchor::builder(d.id.clone()).state_entries(vec![]).max_staleness(300).contingency(Contingency::Escalate).build(&a).unwrap();
        assert_eq!(anchor.contingency, Contingency::Escalate);
    }
}
