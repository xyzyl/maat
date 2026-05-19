//! Generates deterministic test vectors for cross-language MAAT implementations.
//!
//! Run: cargo run --bin maat-generate-vectors > test-vectors.json
//!
//! Every value is derived from fixed seeds and timestamps, so the output
//! is identical on every run, on every platform.

use maat::*;
use maat::scope::ScopeExpr;
use maat::revocation::Revocation;
use maat::serialize::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Fixed seeds for deterministic keypair generation.
fn seed(n: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = n;
    s
}

/// Fixed nonce from a single byte.
fn fixed_nonce(n: u8) -> Nonce {
    let mut bytes = [0u8; 16];
    bytes[0] = n;
    Nonce(bytes)
}

/// Fixed timestamp: 2026-01-01T00:00:00Z
const T0: u64 = 1767225600;

fn main() {
    let mut vectors: Vec<Value> = Vec::new();

    // ================================================================
    // Category 1: Cryptographic primitives
    // ================================================================

    // 1.1: Keypair from seed
    {
        let kp = Keypair::from_seed(seed(1));
        vectors.push(json!({
            "id": "crypto-001",
            "category": "crypto",
            "description": "Ed25519 keypair from seed",
            "input": {
                "seed_hex": hex(&seed(1))
            },
            "expected": {
                "public_key_hex": hex(&kp.public_key.key_data),
                "public_key_b64": b64(&kp.public_key.key_data),
                "algorithm": "ed25519"
            }
        }));
    }

    // 1.2: Second keypair from different seed
    {
        let kp = Keypair::from_seed(seed(2));
        vectors.push(json!({
            "id": "crypto-002",
            "category": "crypto",
            "description": "Ed25519 keypair from second seed",
            "input": {
                "seed_hex": hex(&seed(2))
            },
            "expected": {
                "public_key_hex": hex(&kp.public_key.key_data),
                "public_key_b64": b64(&kp.public_key.key_data)
            }
        }));
    }

    // 1.3: SHA-256 of empty input
    {
        let hash = maat::crypto::sha256(b"");
        vectors.push(json!({
            "id": "crypto-003",
            "category": "crypto",
            "description": "SHA-256 of empty string",
            "input": { "data_hex": "" },
            "expected": {
                "hash_hex": hex(&hash)
            }
        }));
    }

    // 1.4: SHA-256 of known input
    {
        let hash = maat::crypto::sha256(b"MAAT");
        vectors.push(json!({
            "id": "crypto-004",
            "category": "crypto",
            "description": "SHA-256 of 'MAAT'",
            "input": { "data_hex": hex(b"MAAT") },
            "expected": {
                "hash_hex": hex(&hash)
            }
        }));
    }

    // 1.5: Sign and verify
    {
        let kp = Keypair::from_seed(seed(1));
        let msg = b"test message";
        let sig = kp.sign(msg).unwrap();
        vectors.push(json!({
            "id": "crypto-005",
            "category": "crypto",
            "description": "Ed25519 signature of known message",
            "input": {
                "seed_hex": hex(&seed(1)),
                "message_hex": hex(msg)
            },
            "expected": {
                "signature_hex": hex(&sig.value),
                "signature_b64": b64(&sig.value),
                "valid": true
            }
        }));
    }

    // ================================================================
    // Category 2: Scope containment
    // ================================================================

    let scope_tests = vec![
        ("scope-001", "Identical scopes", 
         ScopeExpr::new(vec!["finance:payment".into()]),
         ScopeExpr::new(vec!["finance:payment".into()]),
         true),
        ("scope-002", "Child narrower than parent",
         ScopeExpr::new(vec!["finance:payment".into()]),
         ScopeExpr::new(vec!["finance".into()]),
         true),
        ("scope-003", "Child wider than parent — fails",
         ScopeExpr::new(vec!["finance".into()]),
         ScopeExpr::new(vec!["finance:payment".into()]),
         false),
        ("scope-004", "Disjoint scopes — fails",
         ScopeExpr::new(vec!["travel".into()]),
         ScopeExpr::new(vec!["finance".into()]),
         false),
        ("scope-005", "Deep descendant contained",
         ScopeExpr::new(vec!["org:dept:team:project:task".into()]),
         ScopeExpr::new(vec!["org".into()]),
         true),
        ("scope-006", "Multiple child grants all covered",
         ScopeExpr::new(vec!["finance:payment".into(), "travel:booking".into()]),
         ScopeExpr::new(vec!["finance".into(), "travel".into()]),
         true),
        ("scope-007", "One child grant not covered — fails",
         ScopeExpr::new(vec!["finance:payment".into(), "admin:delete".into()]),
         ScopeExpr::new(vec!["finance".into()]),
         false),
        ("scope-008", "Empty child always contained",
         ScopeExpr::new(vec![]),
         ScopeExpr::new(vec!["finance".into()]),
         true),
        ("scope-009", "Non-empty child in empty parent — fails",
         ScopeExpr::new(vec!["finance".into()]),
         ScopeExpr::new(vec![]),
         false),
        ("scope-010", "String prefix not scope ancestor — fails",
         ScopeExpr::new(vec!["finance".into()]),
         ScopeExpr::new(vec!["fin".into()]),
         false),
        ("scope-011", "Parent deny inherited by child",
         ScopeExpr::with_deny(vec!["finance:payment".into()], vec!["finance:payment:execute".into()]),
         ScopeExpr::with_deny(vec!["finance".into()], vec!["finance:payment:execute".into()]),
         true),
        ("scope-012", "Parent deny NOT inherited — fails",
         ScopeExpr::new(vec!["finance:payment".into()]),
         ScopeExpr::with_deny(vec!["finance".into()], vec!["finance:payment:execute".into()]),
         false),
        ("scope-013", "Child avoids denied subtree entirely",
         ScopeExpr::new(vec!["finance:reporting".into()]),
         ScopeExpr::with_deny(vec!["finance".into()], vec!["finance:payment".into()]),
         true),
        ("scope-014", "Child can deny more than parent",
         ScopeExpr::with_deny(vec!["finance:payment".into()], vec!["finance:payment:execute".into(), "finance:payment:refund".into()]),
         ScopeExpr::with_deny(vec!["finance".into()], vec!["finance:payment:execute".into()]),
         true),
    ];

    for (id, desc, child, parent, expected) in &scope_tests {
        vectors.push(json!({
            "id": id,
            "category": "scope",
            "description": desc,
            "input": {
                "child": child,
                "parent": parent
            },
            "expected": {
                "contained": expected
            }
        }));
    }

    // Scope permits tests
    let permits_tests = vec![
        ("scope-015", "Exact match permitted",
         ScopeExpr::new(vec!["finance:payment:execute".into()]),
         "finance:payment:execute", true),
        ("scope-016", "Descendant permitted",
         ScopeExpr::new(vec!["finance".into()]),
         "finance:payment:execute", true),
        ("scope-017", "Not covered — denied",
         ScopeExpr::new(vec!["finance".into()]),
         "travel:booking", false),
        ("scope-018", "Denied by deny list",
         ScopeExpr::with_deny(vec!["finance".into()], vec!["finance:payment:execute".into()]),
         "finance:payment:execute", false),
        ("scope-019", "Sibling of denied — permitted",
         ScopeExpr::with_deny(vec!["finance".into()], vec!["finance:payment:execute".into()]),
         "finance:payment:search", true),
        ("scope-020", "Parent of grant not permitted",
         ScopeExpr::new(vec!["finance:payment".into()]),
         "finance", false),
    ];

    for (id, desc, scope, atom, expected) in &permits_tests {
        vectors.push(json!({
            "id": id,
            "category": "scope",
            "description": desc,
            "input": {
                "scope": scope,
                "action_atom": atom
            },
            "expected": {
                "permitted": expected
            }
        }));
    }

    // Atom validation
    let validation_tests = vec![
        ("scope-021", "Valid simple atom", "finance:payment:execute", true),
        ("scope-022", "Valid single segment", "finance", true),
        ("scope-023", "Valid dotted namespace", "com.acme.erp:invoice", true),
        ("scope-024", "Valid 8 segments (max)", "a:b:c:d:e:f:g:h", true),
        ("scope-025", "Invalid empty", "", false),
        ("scope-026", "Invalid uppercase", "Finance:Payment", false),
        ("scope-027", "Invalid 9 segments", "a:b:c:d:e:f:g:h:i", false),
        ("scope-028", "Invalid empty segment", "finance::payment", false),
        ("scope-029", "Invalid space", "finance:payment execute", false),
        ("scope-030", "Invalid special char", "finance:payment@x", false),
    ];

    for (id, desc, atom, expected) in &validation_tests {
        vectors.push(json!({
            "id": id,
            "category": "scope",
            "description": desc,
            "input": { "atom": atom },
            "expected": { "valid": expected }
        }));
    }

    // ================================================================
    // Category 3: Delegation
    // ================================================================

    // 3.1: Root delegation with known values
    {
        let principal = Keypair::from_seed(seed(1));
        let agent = Keypair::from_seed(seed(2));
        let agent_pk = agent.public_key.clone();

        let d = Delegation::builder(agent_pk, ScopeExpr::new(vec!["finance:payment".into()]))
            .principal(principal.public_key.clone())
            .not_before(T0)
            .not_after(T0 + 3600)
            .max_depth(1)
            .nonce(fixed_nonce(1))
            .build(&principal).unwrap();

        let canonical = canonical_delegation_bytes(&d);

        vectors.push(json!({
            "id": "deleg-001",
            "category": "delegation",
            "description": "Root delegation with known seed, nonce, and timestamps",
            "input": {
                "principal_seed_hex": hex(&seed(1)),
                "agent_seed_hex": hex(&seed(2)),
                "scope": { "grant": ["finance:payment"], "deny": [] },
                "not_before": T0,
                "not_after": T0 + 3600,
                "max_depth": 1,
                "nonce_hex": hex(&fixed_nonce(1).0)
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&d.id.0),
                "object_id_b64": d.id.to_base64(),
                "signature_hex": hex(&d.signature.value),
                "version": 1,
                "type": 1
            }
        }));
    }

    // 3.2: Delegation with constraints
    {
        let principal = Keypair::from_seed(seed(3));
        let agent = Keypair::from_seed(seed(4));
        let agent_pk = agent.public_key.clone();

        let d = Delegation::builder(agent_pk, ScopeExpr::new(vec!["travel:booking:purchase".into()]))
            .principal(principal.public_key.clone())
            .constraints(vec![
                Constraint::MaxValue { currency: "USD".into(), amount: 50000, decimals: 2 },
                Constraint::DomainAllow { domains: vec!["api.airline.com".into()] },
            ])
            .not_before(T0)
            .not_after(T0 + 86400)
            .max_depth(0)
            .nonce(fixed_nonce(2))
            .build(&principal).unwrap();

        let canonical = canonical_delegation_bytes(&d);

        vectors.push(json!({
            "id": "deleg-002",
            "category": "delegation",
            "description": "Delegation with MaxValue and DomainAllow constraints",
            "input": {
                "principal_seed_hex": hex(&seed(3)),
                "agent_seed_hex": hex(&seed(4)),
                "scope": { "grant": ["travel:booking:purchase"], "deny": [] },
                "constraints": [
                    { "type": "max_value", "currency": "USD", "amount": 50000, "decimals": 2 },
                    { "type": "domain_allow", "domains": ["api.airline.com"] }
                ],
                "not_before": T0,
                "not_after": T0 + 86400,
                "max_depth": 0,
                "nonce_hex": hex(&fixed_nonce(2).0)
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&d.id.0),
                "signature_hex": hex(&d.signature.value)
            }
        }));
    }

    // 3.3: Delegation with deny scope
    {
        let principal = Keypair::from_seed(seed(5));
        let agent = Keypair::from_seed(seed(6));
        let agent_pk = agent.public_key.clone();

        let d = Delegation::builder(
            agent_pk,
            ScopeExpr::with_deny(
                vec!["finance".into()],
                vec!["finance:payment:execute".into()],
            ),
        )
        .principal(principal.public_key.clone())
        .not_before(T0)
        .not_after(T0 + 3600)
        .nonce(fixed_nonce(3))
        .build(&principal).unwrap();

        let canonical = canonical_delegation_bytes(&d);

        vectors.push(json!({
            "id": "deleg-003",
            "category": "delegation",
            "description": "Delegation with deny list",
            "input": {
                "principal_seed_hex": hex(&seed(5)),
                "agent_seed_hex": hex(&seed(6)),
                "scope": { "grant": ["finance"], "deny": ["finance:payment:execute"] },
                "not_before": T0,
                "not_after": T0 + 3600,
                "nonce_hex": hex(&fixed_nonce(3).0)
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&d.id.0),
                "signature_hex": hex(&d.signature.value)
            }
        }));
    }

    // 3.4: Sub-delegation (chain depth 1)
    {
        let principal = Keypair::from_seed(seed(10));
        let agent_a = Keypair::from_seed(seed(11));
        let agent_a_pk = agent_a.public_key.clone();
        let agent_b = Keypair::from_seed(seed(12));
        let agent_b_pk = agent_b.public_key.clone();

        let root = Delegation::builder(agent_a_pk, ScopeExpr::new(vec!["finance".into()]))
            .principal(principal.public_key.clone())
            .not_before(T0).not_after(T0 + 3600).max_depth(1)
            .nonce(fixed_nonce(10))
            .build(&principal).unwrap();

        let sub = Delegation::builder(agent_b_pk, ScopeExpr::new(vec!["finance:payment".into()]))
            .principal(agent_a.public_key.clone())
            .not_before(T0).not_after(T0 + 3600).max_depth(0)
            .nonce(fixed_nonce(11))
            .parent(root.id.clone(), vec![root.clone()])
            .build(&agent_a).unwrap();

        let canonical = canonical_delegation_bytes(&sub);

        vectors.push(json!({
            "id": "deleg-004",
            "category": "delegation",
            "description": "Sub-delegation with attenuated scope (depth 1)",
            "input": {
                "root_principal_seed_hex": hex(&seed(10)),
                "agent_a_seed_hex": hex(&seed(11)),
                "agent_b_seed_hex": hex(&seed(12)),
                "root_scope": { "grant": ["finance"], "deny": [] },
                "sub_scope": { "grant": ["finance:payment"], "deny": [] },
                "root_nonce_hex": hex(&fixed_nonce(10).0),
                "sub_nonce_hex": hex(&fixed_nonce(11).0),
                "not_before": T0,
                "not_after": T0 + 3600
            },
            "expected": {
                "root_id_hex": hex(&root.id.0),
                "sub_id_hex": hex(&sub.id.0),
                "sub_canonical_hex": hex(&canonical),
                "sub_signature_hex": hex(&sub.signature.value),
                "scope_contained": true,
                "chain_valid": true
            }
        }));
    }

    // ================================================================
    // Category 4: Anchor
    // ================================================================

    {
        let agent = Keypair::from_seed(seed(20));
        let deleg_id = ObjectId([0x42; 32]);
        let state_data = b"account_balance:$12340.00";
        let state_hash = maat::crypto::sha256(state_data);

        let anchor = Anchor::builder(deleg_id.clone()).state_entries(vec![StateEntry {
                source_uri: "https://api.bank.com/v1/balance".into(),
                state_hash: state_hash.to_vec(),
                hash_alg: HashAlgorithm::Sha256,
                label: "account_balance".into(),
            }]).max_staleness(300).contingency(Contingency::Abort).nonce(fixed_nonce(20)).created_at(T0,).build(&agent).unwrap();

        let canonical = canonical_anchor_bytes(&anchor);

        vectors.push(json!({
            "id": "anchor-001",
            "category": "anchor",
            "description": "Anchor with single state entry",
            "input": {
                "agent_seed_hex": hex(&seed(20)),
                "delegation_id_hex": hex(&deleg_id.0),
                "state_data_hex": hex(state_data),
                "state_hash_hex": hex(&state_hash),
                "source_uri": "https://api.bank.com/v1/balance",
                "max_staleness": 300,
                "contingency": "abort",
                "nonce_hex": hex(&fixed_nonce(20).0),
                "created_at": T0
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&anchor.id.0),
                "signature_hex": hex(&anchor.signature.value),
                "fresh_at_t0": anchor.is_fresh_at(T0),
                "fresh_at_t0_plus_300": anchor.is_fresh_at(T0 + 300),
                "fresh_at_t0_plus_301": anchor.is_fresh_at(T0 + 301)
            }
        }));
    }

    // Anchor with no state entries
    {
        let agent = Keypair::from_seed(seed(21));
        let anchor = Anchor::builder(ObjectId([0x01; 32])).state_entries(vec![]).max_staleness(60).contingency(Contingency::Retry).nonce(fixed_nonce(21)).created_at(T0,).build(&agent).unwrap();

        let canonical = canonical_anchor_bytes(&anchor);

        vectors.push(json!({
            "id": "anchor-002",
            "category": "anchor",
            "description": "Anchor with no state entries, retry contingency",
            "input": {
                "agent_seed_hex": hex(&seed(21)),
                "max_staleness": 60,
                "contingency": "retry",
                "nonce_hex": hex(&fixed_nonce(21).0),
                "created_at": T0
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&anchor.id.0),
                "signature_hex": hex(&anchor.signature.value)
            }
        }));
    }

    // ================================================================
    // Category 5: Receipt
    // ================================================================

    {
        let executor = Keypair::from_seed(seed(30));
        let deleg_id = ObjectId([0x01; 32]);
        let anchor_id = ObjectId([0x02; 32]);
        let action_value = maat::crypto::sha256(b"ticket:SFO-JFK:confirmation-ABC");

        let receipt = Receipt::new_deterministic(
            &executor,
            deleg_id.clone(),
            anchor_id.clone(),
            Action {
                scope_used: "travel:booking:purchase".into(),
                description: "flight_purchase".into(),
                value: action_value.to_vec(),
            },
            Outcome::Success,
            None,
            vec![deleg_id.clone()],
            fixed_nonce(30),
            T0 + 120,
        ).unwrap();

        let canonical = canonical_receipt_bytes(&receipt);

        vectors.push(json!({
            "id": "receipt-001",
            "category": "receipt",
            "description": "Successful receipt with single delegation chain",
            "input": {
                "executor_seed_hex": hex(&seed(30)),
                "delegation_id_hex": hex(&deleg_id.0),
                "anchor_id_hex": hex(&anchor_id.0),
                "action": {
                    "scope_used": "travel:booking:purchase",
                    "description": "flight_purchase",
                    "value_hex": hex(&action_value)
                },
                "outcome": "success",
                "executed_at": T0 + 120,
                "nonce_hex": hex(&fixed_nonce(30).0)
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&receipt.id.0),
                "signature_hex": hex(&receipt.signature.value),
                "version": 1,
                "type": 3
            }
        }));
    }

    // Receipt with failure outcome
    {
        let executor = Keypair::from_seed(seed(31));
        let receipt = Receipt::new_deterministic(
            &executor,
            ObjectId([0x10; 32]),
            ObjectId([0x20; 32]),
            Action {
                scope_used: "finance:payment:execute".into(),
                description: "wire_transfer".into(),
                value: vec![],
            },
            Outcome::Failure,
            Some("insufficient_funds".into()),
            vec![ObjectId([0x10; 32])],
            fixed_nonce(31),
            T0 + 60,
        ).unwrap();

        let canonical = canonical_receipt_bytes(&receipt);

        vectors.push(json!({
            "id": "receipt-002",
            "category": "receipt",
            "description": "Failed receipt with outcome detail",
            "input": {
                "executor_seed_hex": hex(&seed(31)),
                "outcome": "failure",
                "outcome_detail": "insufficient_funds",
                "executed_at": T0 + 60,
                "nonce_hex": hex(&fixed_nonce(31).0)
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&receipt.id.0),
                "signature_hex": hex(&receipt.signature.value)
            }
        }));
    }

    // ================================================================
    // Category 6: Revocation
    // ================================================================

    {
        let principal = Keypair::from_seed(seed(40));
        let deleg_id = ObjectId([0x42; 32]);

        let rev = Revocation::new_deterministic(
            &principal, deleg_id.clone(),
            RevocationReason::Voluntary, T0 + 43200,
        ).unwrap();

        let canonical = canonical_revocation_bytes(&rev);

        vectors.push(json!({
            "id": "revoke-001",
            "category": "revocation",
            "description": "Voluntary revocation",
            "input": {
                "principal_seed_hex": hex(&seed(40)),
                "delegation_id_hex": hex(&deleg_id.0),
                "reason": "voluntary",
                "revoked_at": T0 + 43200
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&rev.id.0),
                "signature_hex": hex(&rev.signature.value),
                "version": 1,
                "type": 4
            }
        }));
    }

    {
        let principal = Keypair::from_seed(seed(41));
        let rev = Revocation::new_deterministic(
            &principal, ObjectId([0x99; 32]),
            RevocationReason::KeyCompromise, T0,
        ).unwrap();

        let canonical = canonical_revocation_bytes(&rev);

        vectors.push(json!({
            "id": "revoke-002",
            "category": "revocation",
            "description": "Key compromise revocation",
            "input": {
                "principal_seed_hex": hex(&seed(41)),
                "reason": "key_compromise",
                "revoked_at": T0
            },
            "expected": {
                "canonical_bytes_hex": hex(&canonical),
                "object_id_hex": hex(&rev.id.0),
                "signature_hex": hex(&rev.signature.value)
            }
        }));
    }

    // ================================================================
    // Category 7: Full end-to-end scenario
    // ================================================================

    {
        let human = Keypair::from_seed(seed(50));
        let ai_agent = Keypair::from_seed(seed(51));
        let ai_agent_pk = ai_agent.public_key.clone();
        let payment_agent = Keypair::from_seed(seed(52));
        let payment_agent_pk = payment_agent.public_key.clone();
        let airline = Keypair::from_seed(seed(53));

        // Step 1: Root delegation
        let root = Delegation::builder(
            ai_agent_pk,
            ScopeExpr::new(vec!["travel:booking:search".into(), "travel:booking:purchase".into()]),
        )
        .principal(human.public_key.clone())
        .constraints(vec![
            Constraint::MaxValue { currency: "USD".into(), amount: 50000, decimals: 2 },
            Constraint::DomainAllow { domains: vec!["preferred-airline.com".into()] },
            Constraint::RequireAnchorFreshness { max_age_seconds: 300 },
        ])
        .not_before(T0).not_after(T0 + 86400).max_depth(1)
        .nonce(fixed_nonce(50))
        .build(&human).unwrap();

        // Step 2: Sub-delegation
        let sub = Delegation::builder(
            payment_agent_pk,
            ScopeExpr::new(vec!["travel:booking:purchase".into()]),
        )
        .principal(ai_agent.public_key.clone())
        .constraints(vec![
            Constraint::MaxValue { currency: "USD".into(), amount: 50000, decimals: 2 },
            Constraint::MaxRate { count: 1, period_seconds: 86400 },
            Constraint::DomainAllow { domains: vec!["preferred-airline.com".into()] },
            Constraint::RequireAnchorFreshness { max_age_seconds: 300 },
        ])
        .not_before(T0).not_after(T0 + 86400).max_depth(0)
        .nonce(fixed_nonce(51))
        .parent(root.id.clone(), vec![root.clone()])
        .build(&ai_agent).unwrap();

        // Step 3: Anchor
        let price_data = b"flight SFO-JFK 2026-04-15 $437.50";
        let price_hash = maat::crypto::sha256(price_data);

        let anchor = Anchor::builder(sub.id.clone()).state_entries(vec![StateEntry {
                source_uri: "https://api.preferred-airline.com/v2/flights".into(),
                state_hash: price_hash.to_vec(),
                hash_alg: HashAlgorithm::Sha256,
                label: "flight_price".into(),
            }]).max_staleness(300).contingency(Contingency::Abort).nonce(fixed_nonce(52)).created_at(T0 + 60,).build(&payment_agent).unwrap();

        // Step 4: Receipt
        let receipt = Receipt::new_deterministic(
            &airline,
            sub.id.clone(),
            anchor.id.clone(),
            Action {
                scope_used: "travel:booking:purchase".into(),
                description: "flight_purchase".into(),
                value: maat::crypto::sha256(b"confirmation:ABC123").to_vec(),
            },
            Outcome::Success,
            None,
            vec![root.id.clone(), sub.id.clone()],
            fixed_nonce(53),
            T0 + 120,
        ).unwrap();

        vectors.push(json!({
            "id": "e2e-001",
            "category": "end_to_end",
            "description": "Complete flight booking scenario — delegation, sub-delegation, anchor, receipt",
            "input": {
                "human_seed_hex": hex(&seed(50)),
                "ai_agent_seed_hex": hex(&seed(51)),
                "payment_agent_seed_hex": hex(&seed(52)),
                "airline_seed_hex": hex(&seed(53)),
                "timestamp_base": T0,
                "price_data_hex": hex(price_data)
            },
            "expected": {
                "root_delegation_id_hex": hex(&root.id.0),
                "sub_delegation_id_hex": hex(&sub.id.0),
                "anchor_id_hex": hex(&anchor.id.0),
                "receipt_id_hex": hex(&receipt.id.0),
                "root_signature_hex": hex(&root.signature.value),
                "sub_signature_hex": hex(&sub.signature.value),
                "anchor_signature_hex": hex(&anchor.signature.value),
                "receipt_signature_hex": hex(&receipt.signature.value),
                "scope_contained": true,
                "anchor_fresh_at_execution": anchor.is_fresh_at(T0 + 120),
                "receipt_outcome": "success",
                "delegation_chain_length": 2
            }
        }));
    }

    // ================================================================
    // Category 8: Magic bytes and type codes
    // ================================================================

    vectors.push(json!({
        "id": "format-001",
        "category": "format",
        "description": "Magic bytes and type codes for all object types",
        "expected": {
            "magic_hex": "4D414154",
            "magic_ascii": "MAAT",
            "type_codes": {
                "delegation": 1,
                "anchor": 2,
                "receipt": 3,
                "revocation": 4
            },
            "version": 1
        }
    }));

    // ================================================================
    // Output
    // ================================================================

    let output = json!({
        "maat_version": "0.1.0",
        "generated_by": "maat-generate-vectors",
        "description": "Deterministic test vectors for cross-language MAAT implementations. All cryptographic values are derived from fixed seeds and timestamps.",
        "fixed_timestamp_t0": T0,
        "fixed_timestamp_t0_iso": "2026-01-01T00:00:00Z",
        "vector_count": vectors.len(),
        "vectors": vectors
    });

    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
