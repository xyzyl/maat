# MAAT

A minimal, composable, cryptographically enforceable protocol for delegated agency.

MAAT defines three primitives — **Delegation**, **Anchor**, and **Receipt** — that together form a complete verification loop for autonomous action on behalf of a principal. If an agent acts, the protocol makes it provable *who authorized it*, *what state it believed it was acting against*, and *what actually happened*.

## Quick Start

```rust
use MAAT::*;
use MAAT::scope::ScopeExpr;
use MAAT::verify::{ActionRequest, VerificationContext};

// Generate keys
let human = Keypair::generate();
let agent = Keypair::generate();
let executor = Keypair::generate();

// 1. Delegate: human grants agent permission to act
let delegation = Delegation::builder(
    agent.public_key.clone(),
    ScopeExpr::new(vec!["finance:payment:execute".into()]),
)
.constraints(vec![Constraint::MaxValue {
    currency: "USD".into(),
    amount: 50000, // $500.00
    decimals: 2,
}])
.not_after(now().unwrap() + 3600)
.build(&human)
.expect("delegation");

// 2. Anchor: agent commits to observed state before acting
let anchor = Anchor::builder(delegation.id.clone())
    .add_state_entry(StateEntry {
        source_uri: "https://api.example.com/balance".into(),
        state_hash: crypto::sha256(b"balance:$12340.00").to_vec(),
        hash_alg: HashAlgorithm::Sha256,
        label: "account_balance".into(),
    })
    .max_staleness(300) // 5 min freshness
    .contingency(Contingency::Abort)
    .build(&agent)
    .expect("anchor");

// 3. Verify: executor checks everything before acting
let mut ctx = VerificationContext::new();
ctx.verify_action_request(&ActionRequest {
    delegation: delegation.clone(),
    delegation_chain: vec![delegation.clone()],
    anchor: anchor.clone(),
    action_scope: "finance:payment:execute".into(),
    domain: None,
    // The delegation carries a MaxValue constraint, so the agent MUST
    // include a structured value_claim. Currency and decimals must
    // match the constraint exactly; amount must be at or below it.
    value_claim: Some(ValueClaim {
        currency: "USD".into(),
        amount: 12340, // $123.40 — well under the $500 cap
        decimals: 2,
    }),
    action_value: None,
}, now().unwrap()).expect("authorized");

// 4. Receipt: executor certifies what happened
let receipt = Receipt::new(
    &executor,
    delegation.id.clone(),
    anchor.id.clone(),
    Action {
        scope_used: "finance:payment:execute".into(),
        description: "wire_transfer".into(),
        value: crypto::sha256(b"tx:abc123").to_vec(),
    },
    Outcome::Success,
    None,
    vec![delegation.id.clone()],
)
.expect("receipt");
```

## The Three Primitives

| Primitive | Who creates it | What it proves |
|-----------|---------------|----------------|
| **Delegation** | Principal (human/system granting authority) | "I authorize agent X to do Y under constraints Z until time T" |
| **Anchor** | Agent (the entity acting on behalf of the principal) | "I believe the world looks like this right now" |
| **Receipt** | Executor (the system that performs the action) | "Here's what actually happened, under this authorization, against this state" |

## Key Properties

**Attenuating delegation.** Sub-delegations can only narrow scope, never widen it. This is structurally enforced — the format makes scope expansion detectable, not merely prohibited by policy.

**Offline-verifiable.** A verifier with the relevant public keys and the object itself can verify without network access. No consensus, no central authority, no connectivity required.

**Separation of concerns.** Agents cannot self-certify their own compliance. Receipts must be signed by the executor, not the agent.

**Transport-agnostic.** Works over HTTPS, gRPC, message queues, QR codes, NFC, or air-gapped USB. The protocol doesn't care how bytes travel.

## CLI Tool

The CLI provides zero-infrastructure MAAT usage — no servers, no setup beyond generating a keypair.

### Generate a keypair

```sh
cargo run --bin maat -- keygen --output keys/alice.json
cargo run --bin maat -- keygen --output keys/agent.json
```

### Create a delegation

```sh
cargo run --bin maat -- delegate \
  --principal keys/alice.json \
  --agent-pubkey keys/agent.json \
  --scope "finance:payment:execute,finance:payment:search" \
  --max-value 50000 \
  --lifetime 3600 \
  --max-depth 1 \
  --output keys/delegation.json
```

### Verify any MAAT object

```sh
cargo run --bin maat -- verify keys/delegation.json
```

### Inspect (pretty-print) an object

```sh
cargo run --bin maat -- inspect keys/delegation.json
```

### Revoke a delegation

```sh
cargo run --bin maat -- revoke \
  --principal keys/alice.json \
  --delegation-id <base64url-id> \
  --reason voluntary \
  --output keys/revocation.json
```

## Cross-Language Test Vectors

Generate deterministic test vectors for implementing MAAT in other languages:

```sh
# macOS / Linux
cargo run --bin maat-generate-vectors > test-vectors.json

# Windows PowerShell
cargo run --bin maat-generate-vectors | Out-File -Encoding utf8 test-vectors.json
```

This outputs a JSON file with fixed seeds, timestamps, and nonces so that every implementation can produce and verify identical cryptographic outputs. The file includes vectors for keypair derivation, SHA-256 hashing, signature generation, scope containment, delegation chains, anchors, receipts, revocations, and a complete end-to-end flight booking scenario.

## Scope Language

Scopes are hierarchical, colon-delimited atoms:

```
finance:payment:execute
travel:booking:search
com.acme.erp:invoice:approve
```

A parent scope contains its children: granting `finance` implicitly grants `finance:payment:execute`. Deny lists carve exceptions. Containment is checkable in O(n) time.

## Dependencies

```toml
ed25519-dalek = { version = "2", features = ["rand_core"] }
sha2 = "0.10"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
rand = "0.8"
base64 = "0.22"
thiserror = "1"
```

No runtime services. No network dependencies. No blockchain. No tokens.

## Testing

```sh
cargo test
```

200 test vectors across 8 test files covering scope containment, delegation chains (depth 1–5), scope attenuation enforcement, temporal containment, constraint inheritance, replay detection, revocation cascades, signature tampering, JSON roundtrips, canonical byte determinism, and the full end-to-end flight booking scenario.

## Project Structure

```
src/
  lib.rs              Module declarations
  types.rs            Core types, enums, error definitions
  crypto.rs           Ed25519 keygen, signing, verification, SHA-256
  scope.rs            Hierarchical scope grammar and containment checks
  serialize.rs        Canonical binary serialization for signing
  delegation.rs       Delegation primitive with builder and chain verification
  anchor.rs           State anchor primitive
  receipt.rs          Executor-signed receipt primitive
  revocation.rs       Revocation records
  verify.rs           ActionRequest verification, replay detection, revocation context
  bin/
    cli.rs            CLI tool (keygen, delegate, verify, inspect, revoke)
    generate_vectors.rs   Deterministic test vector generator
tests/
  scope_tests.rs          47 tests — hierarchy, containment, deny lists, validation
  delegation_tests.rs     37 tests — signatures, chains, attenuation, temporal, constraints
  receipt_revocation_tests.rs  26 tests — outcomes, tampering, revocation reasons
  serialization_tests.rs  24 tests — JSON roundtrips, canonical determinism, magic bytes
  anchor_tests.rs         19 tests — freshness, state entries, contingency
  edge_case_tests.rs      17 tests — deep chains, crypto primitives, multi-agent scenarios
  verify_tests.rs         15 tests — full ActionRequest flow, replay, revocation cascades
  integration.rs           9 tests — end-to-end flight booking, all failure modes
SPEC.md               Full protocol specification
CHANGELOG.md          Version history
LICENSE               MIT OR Apache-2.0
```

## Spec

See [SPEC.md](./SPEC.md) for the full protocol specification.

## License

This project uses a dual-license model designed to support both
open collaboration and long-term ecosystem sustainability.

### Protocol Specification

Protocol specifications and documentation are licensed under:

- CC BY 4.0

This allows anyone to implement, study, and build on the protocol,
including commercial implementations, provided attribution is given.

### Reference Implementation

The reference implementation and associated source code are licensed under:

- GNU Affero General Public License v3.0 (AGPLv3)

If you modify the software and provide it as a network service,
you must make the modified source code available under the AGPLv3.

### Commercial Licensing

Commercial licenses are available for organizations that wish to:

- use the software in proprietary systems
- offer closed-source hosted services
- embed the implementation commercially
- avoid AGPL obligations

For licensing inquiries:

[unavailable at the moment]

See the LICENSE file for additional details.

# Trademark Policy

MAAT, associated logos, and related branding are trademarks
of MAAT group.

The open source licenses used by this project apply to source code
and documentation only and do not grant trademark rights.

## Permitted Use

You may use the trademarks to:

- reference the project factually
- describe compatibility
- discuss or review the project
- identify implementations of the protocol

Examples:

- "Compatible with MAAT"
- "Built on the MAAT protocol"

## Prohibited Use

You may not use the trademarks:

- to imply endorsement or official affiliation
- for modified forks presented as official releases
- in deceptive or confusing ways
- in ways that harm the project's reputation
- as part of another product or company name without permission

## Forks and Modified Versions

You may fork and modify the source code under the applicable licenses,
but modified versions must not be presented as the official project.

## Contact

For trademark or branding inquiries:

[unavailable at the moment]

## Licensing of Contributions

By submitting a contribution to this project, you agree that your
contribution may be distributed under:

- the project's open source licenses
- the project's commercial licensing terms

unless otherwise agreed in writing.
