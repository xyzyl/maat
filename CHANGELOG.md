# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] — 2026-05-11

### Added

- `verify_action_request_with` — free function with pluggable enforcement.
  All stateful predicates (revocation check, replay store, rate counter,
  custom-constraint evaluator, human-confirm evaluator) are now traits
  passed in by the caller. Production verifiers supply distributed,
  durable implementations (Redis + Postgres); single-instance use can
  continue to use the bundled `VerificationContext`.
- `ReplayStore`, `RateStore`, `CustomConstraintEvaluator`,
  `HumanConfirmEvaluator` traits.
- `FailClosedCustomEvaluator` and `FailClosedHumanConfirm` defaults that
  preserve the protocol's fail-closed semantics for unknown custom
  constraints and absent human-confirm signal channels.

### Fixed

- **Chain-revocation propagation bug.** Pre-0.4.0, `verify_action_request`
  used an internal `revoked` HashSet that was only populated through
  `VerificationContext::revoke()` direct calls. The gateway's
  `RevocationCache` (fed by Redis pub/sub) was checked only for the leaf
  delegation, so revoking a *parent* delegation in a chain was silently
  ignored on the verify path. Now the `is_revoked` callback is consulted
  for every delegation in the chain.

### Changed

- `VerificationContext::verify_action_request(&mut self, req, now)`
  remains for backward compatibility, but is now a thin wrapper around
  `verify_action_request_with` using the context's internal state plus
  fail-closed evaluators. No struct-literal break this release.

## [0.3.0] — 2026-05-09

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] — 2026-05-09

### Added

- `ActionRequest.action_value: Option<Vec<u8>>` — opaque bytes the
  executor copies verbatim into `Action.value` of the issued receipt.
  Allows agents to commit to arbitrary structured data (recipient
  lists, deploy targets, refund order IDs, anything) that the
  eventual resource will inspect, without forcing the protocol to
  prescribe a specific shape. Used by the SDK's `ActionDescriptor`
  abstraction (Slice 9) to expose generic action commitments rather
  than hardcoding `ValueClaim`.

### Changed

- **BREAKING (Rust API only):** `ActionRequest` gained a public field
  `action_value: Option<Vec<u8>>`. Existing struct-literal
  construction must be updated to include the new field (typically
  `action_value: None` when no descriptor is in play). The wire
  format is fully backward-compatible: the field uses
  `#[serde(default, skip_serializing_if = "Option::is_none")]`, so
  0.2.x serialized requests deserialize correctly under 0.3.0, and
  0.3.0-emitted requests with `action_value: None` look identical on
  the wire to 0.2.x requests.

### Notes for executors

When `action_value` is present in an ActionRequest, executors MUST
copy it verbatim into the issued receipt's `Action.value` field. When
absent, the established convention is to JSON-encode `value_claim`
into `Action.value` if `value_claim` is present, else write empty
bytes. `action_value` and `value_claim` are independent: `value_claim`
feeds MaxValue enforcement at the verifier; `action_value` is the
agent's commitment to the resource. Both can be present in the same
request; both can be absent. When both are present, `action_value`
determines `Action.value` and `value_claim` is still consulted for
MaxValue enforcement.

The protocol library's `verify_action_request` does not interpret
`action_value` — it's opaque from the verifier's perspective.

## [0.2.0] — 2026-05-08

### Added

- `Keypair::secret_seed()` accessor returning the 32-byte signing seed.
  Allows long-lived agents to persist their identity across restarts.
  The caller is responsible for protecting the seed at rest. Additive
  on the protocol level (no wire-format change).

### Changed

- **BREAKING (Rust API only):** `ActionRequest` gained a public field
  `value_claim: Option<ValueClaim>`. Existing struct-literal
  construction (`ActionRequest { delegation, delegation_chain, anchor,
  action_scope, domain }`) will fail to compile and must be updated
  to include the new field (typically `value_claim: None` when no
  `MaxValue` constraint is in play). Wire format is unchanged —
  serialized ActionRequests from 0.1.x deserialize correctly because
  the field is optional and defaults to `None`.

## [0.1.1] — 2026-04-27

### Added

- `ValueClaim` type (`{ currency: String, amount: u64, decimals: u8 }`)
  representing the agent's structured commitment to a per-action value.
- `value_claim: Option<ValueClaim>` field on `ActionRequest`.

### Changed

- `verify_action_request` now actively enforces the `MaxValue`
  constraint against the request's `value_claim`. The previous
  documentation describing MaxValue as "application-specific, not
  interpreted by the verifier" no longer matches behavior. Specifically:
  - If a `MaxValue` constraint is present and `value_claim` is absent,
    the request is rejected (fail closed).
  - If `value_claim.currency` differs from the constraint's currency,
    the request is rejected.
  - If `value_claim.decimals` differs from the constraint's decimals,
    the request is rejected.
  - If `value_claim.amount` exceeds the constraint's amount, the
    request is rejected.

  Mirrors the symmetric DomainAllow/DomainDeny "missing required field
  → reject" semantics. SPEC.md §4.2.1 and §8.1 updated accordingly.

## [0.1.0] — 2026-04-12

### Added

- Initial protocol specification (SPEC.md)
- Three core primitives: Delegation, Anchor, Receipt
- Revocation records
- Hierarchical scope language with containment checking
- Scope attenuation enforcement for delegation chains
- Constraint system (MaxValue, MaxRate, DomainAllow, DomainDeny, RequireAnchorFreshness, RequireHumanConfirm, Custom)
- Constraint inheritance verification
- Canonical binary serialization for signing
- JSON serialization with base64url encoding
- Ed25519 signature support (baseline)
- SHA-256 hashing for ObjectIDs and state anchors
- Replay detection via nonce tracking
- Full delegation chain verification (depth, scope, temporal, constraint)
- VerificationContext with revocation and nonce tracking
- CLI tool: keygen, delegate, verify, inspect, revoke
- Deterministic test vector generator for cross-language implementations
- 200 test vectors across 8 test files
- Zero-infrastructure mode: two parties, two keypairs, no servers
