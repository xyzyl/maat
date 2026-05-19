//! Tests for MaxValue constraint enforcement against ValueClaim (Slice 7).
//!
//! These tests verify the new behavior: MaxValue, previously silently
//! accepted by the protocol, is now enforced when the agent submits a
//! structured ValueClaim. Missing claim → fail closed.

use maat::scope::ScopeExpr;
use maat::verify::{ActionRequest, VerificationContext};
use maat::*;

fn fixed_time() -> u64 {
    1_767_225_600 // 2026-01-01T00:00:00Z, matches existing test vectors
}

fn build_delegation_with_constraints(
    principal: &Keypair,
    agent_pk: PublicKey,
    constraints: Vec<Constraint>,
    t: u64,
) -> Delegation {
    Delegation::builder(agent_pk, ScopeExpr::new(vec!["commerce:purchase".into()]))
        .constraints(constraints)
        .not_before(t)
        .not_after(t + 3600)
        .max_depth(0)
        .build(principal)
        .unwrap()
}

fn build_anchor(agent: &Keypair, delegation_id: ObjectId, t: u64) -> Anchor {
    Anchor::builder(delegation_id)
        .state_entries(vec![])
        .max_staleness(300)
        .contingency(Contingency::Abort)
        .created_at(t)
        .build(agent)
        .unwrap()
}

#[test]
fn max_value_passes_when_claim_within_cap() {
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = fixed_time();

    let delegation = build_delegation_with_constraints(
        &principal,
        agent.public_key.clone(),
        vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 5000, // $50.00
            decimals: 2,
        }],
        t,
    );
    let anchor = build_anchor(&agent, delegation.id.clone(), t);

    let req = ActionRequest {
        delegation: delegation.clone(),
        delegation_chain: vec![delegation],
        anchor,
        action_scope: "commerce:purchase".into(),
        domain: None,
        value_claim: Some(ValueClaim {
            currency: "USD".into(),
            amount: 4000, // $40.00, within cap
            decimals: 2,
        }),
        action_value: None,
    };

    let mut ctx = VerificationContext::new();
    assert!(ctx.verify_action_request(&req, t).is_ok());
}

#[test]
fn max_value_rejects_when_claim_exceeds_cap() {
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = fixed_time();

    let delegation = build_delegation_with_constraints(
        &principal,
        agent.public_key.clone(),
        vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 5000,
            decimals: 2,
        }],
        t,
    );
    let anchor = build_anchor(&agent, delegation.id.clone(), t);

    let req = ActionRequest {
        delegation: delegation.clone(),
        delegation_chain: vec![delegation],
        anchor,
        action_scope: "commerce:purchase".into(),
        domain: None,
        value_claim: Some(ValueClaim {
            currency: "USD".into(),
            amount: 6000, // $60.00, over cap
            decimals: 2,
        }),
        action_value: None,
    };

    let mut ctx = VerificationContext::new();
    assert!(matches!(
        ctx.verify_action_request(&req, t),
        Err(MaatError::ConstraintViolated(_))
    ));
}

#[test]
fn max_value_rejects_on_currency_mismatch() {
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = fixed_time();

    let delegation = build_delegation_with_constraints(
        &principal,
        agent.public_key.clone(),
        vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 5000,
            decimals: 2,
        }],
        t,
    );
    let anchor = build_anchor(&agent, delegation.id.clone(), t);

    let req = ActionRequest {
        delegation: delegation.clone(),
        delegation_chain: vec![delegation],
        anchor,
        action_scope: "commerce:purchase".into(),
        domain: None,
        value_claim: Some(ValueClaim {
            currency: "EUR".into(), // wrong currency
            amount: 4000,
            decimals: 2,
        }),
        action_value: None,
    };

    let mut ctx = VerificationContext::new();
    assert!(matches!(
        ctx.verify_action_request(&req, t),
        Err(MaatError::ConstraintViolated(_))
    ));
}

#[test]
fn max_value_rejects_on_decimals_mismatch() {
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = fixed_time();

    let delegation = build_delegation_with_constraints(
        &principal,
        agent.public_key.clone(),
        vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 5000,
            decimals: 2,
        }],
        t,
    );
    let anchor = build_anchor(&agent, delegation.id.clone(), t);

    let req = ActionRequest {
        delegation: delegation.clone(),
        delegation_chain: vec![delegation],
        anchor,
        action_scope: "commerce:purchase".into(),
        domain: None,
        value_claim: Some(ValueClaim {
            currency: "USD".into(),
            amount: 4000,
            decimals: 3, // mismatched precision
        }),
        action_value: None,
    };

    let mut ctx = VerificationContext::new();
    assert!(matches!(
        ctx.verify_action_request(&req, t),
        Err(MaatError::ConstraintViolated(_))
    ));
}

#[test]
fn max_value_rejects_when_no_claim_provided() {
    // Fail-closed: MaxValue constraint with no value_claim is a violation,
    // mirroring DomainAllow/DomainDeny semantics.
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = fixed_time();

    let delegation = build_delegation_with_constraints(
        &principal,
        agent.public_key.clone(),
        vec![Constraint::MaxValue {
            currency: "USD".into(),
            amount: 5000,
            decimals: 2,
        }],
        t,
    );
    let anchor = build_anchor(&agent, delegation.id.clone(), t);

    let req = ActionRequest {
        delegation: delegation.clone(),
        delegation_chain: vec![delegation],
        anchor,
        action_scope: "commerce:purchase".into(),
        domain: None,
        value_claim: None, // missing!,
        action_value: None,
    };

    let mut ctx = VerificationContext::new();
    assert!(matches!(
        ctx.verify_action_request(&req, t),
        Err(MaatError::ConstraintViolated(_))
    ));
}

#[test]
fn no_max_value_constraint_no_claim_required() {
    // Backward compat: delegations without MaxValue continue to work
    // even when value_claim is None.
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = fixed_time();

    let delegation = build_delegation_with_constraints(
        &principal,
        agent.public_key.clone(),
        vec![],
        t,
    );
    let anchor = build_anchor(&agent, delegation.id.clone(), t);

    let req = ActionRequest {
        delegation: delegation.clone(),
        delegation_chain: vec![delegation],
        anchor,
        action_scope: "commerce:purchase".into(),
        domain: None,
        value_claim: None,
        action_value: None,
    };

    let mut ctx = VerificationContext::new();
    assert!(ctx.verify_action_request(&req, t).is_ok());
}

#[test]
fn value_claim_round_trips_through_json() {
    let claim = ValueClaim {
        currency: "USD".into(),
        amount: 4000,
        decimals: 2,
    };
    let json = serde_json::to_string(&claim).unwrap();
    let back: ValueClaim = serde_json::from_str(&json).unwrap();
    assert_eq!(claim, back);
}

// ─── action_value field tests (0.3.0) ──────────────────────────────────────
//
// `action_value` is opaque to the protocol verifier; it's the agent's
// commitment that gets baked into the receipt for the resource. These
// tests confirm three properties:
//   1. Verifier silently ignores action_value (it's opaque).
//   2. Wire-format round-trips: an absent field deserializes to None,
//      a present field serializes only when populated.
//   3. Backward compatibility: deserializing 0.2.x JSON (no action_value
//      field present) yields None.

#[test]
fn action_value_does_not_affect_verification() {
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = 1_000_000;
    let d = Delegation::builder(
        agent.public_key.clone(),
        ScopeExpr::new(vec!["test:action".into()]),
    )
    .not_before(t)
    .not_after(t + 3600)
    .build(&principal)
    .unwrap();
    let anchor = Anchor::builder(d.id.clone())
        .max_staleness(300)
        .contingency(Contingency::Abort)
        .created_at(t)
        .build(&agent)
        .unwrap();

    // Build identical requests differing only in action_value content.
    let req_with_bytes = ActionRequest {
        delegation: d.clone(),
        delegation_chain: vec![d.clone()],
        anchor: anchor.clone(),
        action_scope: "test:action".into(),
        domain: None,
        value_claim: None,
        action_value: Some(b"arbitrary opaque bytes".to_vec()),
    };
    let req_without_bytes = ActionRequest {
        delegation: d.clone(),
        delegation_chain: vec![d.clone()],
        anchor,
        action_scope: "test:action".into(),
        domain: None,
        value_claim: None,
        action_value: None,
    };

    let mut ctx_a = VerificationContext::new();
    let mut ctx_b = VerificationContext::new();
    assert!(ctx_a.verify_action_request(&req_with_bytes, t).is_ok());
    assert!(ctx_b.verify_action_request(&req_without_bytes, t).is_ok());
}

#[test]
fn action_value_round_trips_through_json() {
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = 1_000_000;
    let d = Delegation::builder(
        agent.public_key.clone(),
        ScopeExpr::new(vec!["test:action".into()]),
    )
    .not_before(t)
    .not_after(t + 3600)
    .build(&principal)
    .unwrap();
    let anchor = Anchor::builder(d.id.clone())
        .max_staleness(300)
        .contingency(Contingency::Abort)
        .created_at(t)
        .build(&agent)
        .unwrap();

    let original = ActionRequest {
        delegation: d.clone(),
        delegation_chain: vec![d.clone()],
        anchor,
        action_scope: "test:action".into(),
        domain: None,
        value_claim: None,
        action_value: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
    };

    let json = serde_json::to_string(&original).unwrap();
    let back: ActionRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(back.action_value, Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
}

#[test]
fn action_value_absent_in_serialized_form_when_none() {
    // skip_serializing_if = "Option::is_none" means the field
    // shouldn't appear in JSON when absent. Important for wire-format
    // backward compat with 0.2.x parsers that don't know the field.
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = 1_000_000;
    let d = Delegation::builder(
        agent.public_key.clone(),
        ScopeExpr::new(vec!["test:action".into()]),
    )
    .not_before(t)
    .not_after(t + 3600)
    .build(&principal)
    .unwrap();
    let anchor = Anchor::builder(d.id.clone())
        .max_staleness(300)
        .contingency(Contingency::Abort)
        .created_at(t)
        .build(&agent)
        .unwrap();

    let req = ActionRequest {
        delegation: d.clone(),
        delegation_chain: vec![d.clone()],
        anchor,
        action_scope: "test:action".into(),
        domain: None,
        value_claim: None,
        action_value: None,
    };

    let json = serde_json::to_string(&req).unwrap();
    assert!(
        !json.contains("action_value"),
        "action_value should not appear in JSON when None; got: {}",
        json
    );
}

#[test]
fn legacy_v02_request_deserializes_without_action_value() {
    // Hand-craft a JSON body matching what a 0.2.x emitter would produce
    // (no action_value field). The 0.3.0 deserializer must accept it
    // and default action_value to None.
    let principal = Keypair::generate();
    let agent = Keypair::generate();
    let t = 1_000_000;
    let d = Delegation::builder(
        agent.public_key.clone(),
        ScopeExpr::new(vec!["test:action".into()]),
    )
    .not_before(t)
    .not_after(t + 3600)
    .build(&principal)
    .unwrap();
    let anchor = Anchor::builder(d.id.clone())
        .max_staleness(300)
        .contingency(Contingency::Abort)
        .created_at(t)
        .build(&agent)
        .unwrap();

    // Construct a 0.2.x-shaped request and serialize.
    // (The serializer skips None values, so this matches a legacy emitter.)
    let legacy = ActionRequest {
        delegation: d.clone(),
        delegation_chain: vec![d.clone()],
        anchor,
        action_scope: "test:action".into(),
        domain: None,
        value_claim: None,
        action_value: None,
    };
    let json = serde_json::to_string(&legacy).unwrap();

    // Deserialize as if we're a 0.3.0 reader receiving a 0.2.x payload.
    let parsed: ActionRequest = serde_json::from_str(&json).unwrap();
    assert!(parsed.action_value.is_none());
}
