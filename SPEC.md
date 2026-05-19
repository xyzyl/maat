# MAAT Protocol Specification

**Version**: 0.3.0  
**Status**: Draft  
**Date**: 2026-05-09  

---

## 1. Introduction

MAAT is a minimal, composable, cryptographically enforceable protocol for delegated agency. It defines three primitives — Delegation, Anchor, and Receipt — that together form a complete verification loop for autonomous action on behalf of a principal.

The protocol makes no assumptions about identity systems, policy engines, transport layers, or key management infrastructure. It accepts public keys as opaque identifiers, treats scope semantics as domain-specific, and requires no global state or connectivity for verification.

### 1.1 Design Principles

1. **Infrastructure, not application.** MAAT is a grammar embedded in other systems.
2. **Adversarial by default.** Every credential may be forged. Every state may be stale.
3. **Adopted under duress.** The cost of first adoption must approach zero.
4. **Replaces nothing, underlies everything.** Any system that can issue MAAT primitives becomes part of the network.
5. **Offline-verifiable.** A verifier holding the relevant public keys and the object itself can verify without network access.
6. **Fail closed.** When a constraint cannot be automatically verified, the system MUST reject the request rather than silently accept it.

### 1.2 Notation

- `||` denotes byte concatenation.
- `H(x)` denotes the hash of `x` using the negotiated hash function.
- `Sign(sk, m)` denotes signing message `m` with secret key `sk`.
- `Verify(pk, m, sig)` denotes verifying signature `sig` over `m` with public key `pk`.
- All integers are unsigned and encoded big-endian unless stated otherwise.
- All timestamps are Unix epoch seconds, unsigned 64-bit integers.

---

## 2. Cryptographic Primitives

### 2.1 Signature Schemes

The protocol defines a registry of approved algorithms identified by a single-byte code:

| Code | Algorithm | Key Size | Signature Size | Status |
|------|-----------|----------|----------------|--------|
| `0x01` | Ed25519 | 32 bytes | 64 bytes | REQUIRED — baseline |
| `0x02` | Ed448 | 57 bytes | 114 bytes | OPTIONAL |
| `0x03` | ML-DSA-65 (Dilithium3) | 1952 bytes | 3293 bytes | RESERVED — post-quantum |

Every implementation MUST support `0x01`. Implementations SHOULD support `0x02`. Code `0x03` is reserved for future activation.

Unknown algorithm codes MUST cause verification to fail (reject, not accept).

### 2.2 Hash Functions

| Code | Algorithm | Output Size | Status |
|------|-----------|-------------|--------|
| `0x01` | SHA-256 | 32 bytes | REQUIRED — baseline |
| `0x02` | BLAKE3 | 32 bytes | RECOMMENDED |
| `0x03` | SHA3-256 | 32 bytes | OPTIONAL |

Hash function codes appear in Anchor state references and content-addressed identifiers.

### 2.3 Object Identifiers

Every MAAT object (Delegation, Anchor, Receipt) is identified by:

```
ObjectID = H(canonical_signing_payload)
```

using SHA-256 regardless of the hash function used elsewhere. This gives a stable, universal addressing scheme.

### 2.4 Signer Abstraction

The protocol does not require that signing keys be held in memory. Any entity capable of producing a valid signature over a byte sequence and reporting its corresponding public key is a valid signer. This explicitly includes hardware security modules (HSMs), cloud key management services (KMS), and hardware tokens (e.g., YubiKey).

Implementations SHOULD define a signer interface that abstracts over the signing mechanism, accepting the message bytes and returning the signature. The reference implementation defines a `Signer` trait for this purpose.

---

## 3. Scope Language

### 3.1 Scope Atoms

A scope atom is a colon-delimited hierarchical string:

```
namespace:category:action[:qualifier]*
```

Examples:

```
finance:payment:execute
finance:payment:execute:single
travel:booking:search
travel:booking:purchase
com.acme.erp:invoice:approve
```

Rules:
- Each segment matches `[a-z0-9._-]+` (lowercase ASCII alphanumeric, dots, underscores, hyphens).
- Maximum depth: 8 segments.
- Maximum total length: 256 bytes UTF-8.
- A scope atom `a:b` contains `a:b:c` (parent contains child).
- Empty segments are invalid (`finance::payment` is rejected).
- Leading or trailing colons are invalid.

Implementations MUST validate scope atoms at delegation creation time. A delegation containing an invalid scope atom MUST NOT be issued.

### 3.2 Scope Expressions

A scope expression is a set of scope atoms combined with operators:

```
ScopeExpr = Grant | Deny | Intersection
Grant      = { "grant": [ScopeAtom, ...] }
Deny       = { "grant": [ScopeAtom, ...], "deny": [ScopeAtom, ...] }
Intersection = computed, not serialized
```

**Grant** enumerates permitted scope atoms. A granted atom `a:b` implicitly grants all descendants `a:b:*`.

**Deny** carves exceptions from grants. `{ "grant": ["finance"], "deny": ["finance:payment:execute"] }` permits all finance operations except payment execution.

### 3.3 Containment Check

Scope B is contained by scope A (`B ⊆ A`) if and only if:

1. Every atom in B's grant set is either (a) equal to an atom in A's grant set, or (b) a descendant of an atom in A's grant set.
2. Every atom in A's deny set that is an ancestor-or-equal of any atom in B's grant set is also present in B's deny set (denials propagate down).
3. No atom in B's grant set is a descendant of an atom in A's deny set, unless B explicitly re-denies it and does not grant it.

This is decidable in O(|A| × |B|) where |X| is the count of atoms in expression X.

**Important:** A string prefix is not a scope ancestor. `fin` is NOT an ancestor of `finance`. Ancestry requires that the ancestor string is followed by a `:` delimiter in the descendant.

### 3.4 Structural Attenuation

A sub-delegation's scope expression MUST satisfy containment within its parent's scope. Verifiers MUST check this. If containment fails, the sub-delegation is invalid.

This is the structural enforcement of attenuation: scope can only narrow, never widen. The format makes widening detectable, not merely prohibited by policy.

---

## 4. Primitive 1: Delegation

### 4.1 Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `version` | uint8 | YES | Protocol version. `0x01` for this spec. |
| `type` | uint8 | YES | `0x01` = Delegation. |
| `id` | bytes(32) | YES | ObjectID (hash of canonical form, computed after signing). |
| `principal` | PublicKey | YES | The granting entity. |
| `agent` | PublicKey | YES | The receiving entity. May be ephemeral. |
| `scope` | ScopeExpr | YES | What actions are permitted. |
| `constraints` | Constraints | NO | Hard limits (see §4.2). |
| `not_before` | uint64 | YES | Activation time (Unix seconds). |
| `not_after` | uint64 | YES | Expiry time (Unix seconds). |
| `max_depth` | uint8 | YES | How many levels of sub-delegation are permitted. `0` = no sub-delegation. |
| `parent_id` | bytes(32) | NO | If this is a sub-delegation, the ObjectID of the parent Delegation. |
| `parent_chain` | []Delegation | NO | Full chain of parent Delegations back to root, for offline verification. |
| `nonce` | bytes(16) | YES | Random nonce to prevent replay and ensure uniqueness. |
| `metadata` | map | NO | Arbitrary key-value pairs. Not covered by scope semantics. |
| `signature` | Signature | YES | Signer's signature over the canonical signing payload (all fields except `id` and `signature`). |

### 4.2 Constraints

Constraints are hard limits that the agent cannot override. They are encoded as a list of typed constraint objects:

| Constraint Type | Code | Fields | Semantics |
|-----------------|------|--------|-----------|
| `max_value` | `0x01` | `currency: string, amount: uint64, decimals: uint8` | Maximum monetary value per action. |
| `max_rate` | `0x02` | `count: uint32, period_seconds: uint64` | Maximum number of actions in a time window. |
| `domain_allow` | `0x03` | `domains: []string` | Actions may only target these domains/systems. |
| `domain_deny` | `0x04` | `domains: []string` | Actions may not target these domains/systems. |
| `require_anchor_freshness` | `0x05` | `max_age_seconds: uint64` | Anchors must be no older than this. |
| `require_human_confirm` | `0x06` | `threshold: string` | Actions matching this scope prefix require out-of-band human confirmation. |
| `custom` | `0x07` | `type_uri: string, value: bytes` | Extension point for domain-specific constraints. |

Constraints are inherited: a sub-delegation inherits all parent constraints and may add stricter ones, but MUST NOT relax them. Verifiers MUST check that every constraint in the parent also appears (equal or stricter) in the child.

#### 4.2.1 Constraint Enforcement

Verifiers MUST enforce constraints as follows:

- **`max_value`**: The action request MUST include a `value_claim` (see §8.1.1) when a `max_value` constraint is present anywhere in the delegation chain. If `value_claim` is absent, REJECT (fail closed). If present, the verifier MUST confirm: (a) `value_claim.currency` equals the constraint's `currency`, (b) `value_claim.decimals` equals the constraint's `decimals`, and (c) `value_claim.amount` does not exceed the constraint's `amount`. Any mismatch or excess MUST cause rejection. The verifier does NOT additionally enforce that the executor's actual charge equals the claim — that match is the executing system's responsibility (see §6.2 on `Action.value`).
- **`max_rate`**: The verifier MUST maintain a sliding-window counter per delegation and reject requests that exceed the rate. Timestamps outside the window MUST be pruned.
- **`domain_allow`**: The action request MUST include the target domain. If the domain is not in the allow list, REJECT. If no domain is provided in the request, REJECT (fail closed).
- **`domain_deny`**: The action request MUST include the target domain. If the domain is in the deny list, REJECT. If no domain is provided, REJECT (fail closed).
- **`require_anchor_freshness`**: The anchor's `max_staleness` MUST NOT exceed this value.
- **`require_human_confirm`**: Cannot be automatically verified. Verifiers MUST reject requests carrying this constraint (fail closed). Out-of-band confirmation must occur before the constraint is removed from the delegation.
- **`custom`**: Cannot be automatically verified by generic verifiers. Verifiers MUST reject requests carrying unknown custom constraints (fail closed). Domain-specific verifiers that understand the constraint type MAY evaluate and accept.

### 4.3 Delegation Construction

When building a delegation:

1. All scope atoms in the grant and deny lists MUST be validated against the scope atom grammar (§3.1). Invalid atoms MUST cause construction to fail.
2. Temporal defaults (`not_before`, `not_after`) SHOULD be captured at signing time, not at builder initialization time, to avoid stale timestamps.
3. The signer is provided at signing time. The builder does not consume or hold the signing identity, allowing a single signer to issue multiple delegations.

### 4.4 Delegation Verification

A verifier receiving a Delegation MUST:

1. Check `version` is supported. If not, REJECT.
2. Check `type` is `0x01`.
3. Verify `signature` against `principal` over the canonical signing payload (all fields except `id` and `signature`).
4. Check `not_before <= now <= not_after`.
5. If `parent_id` is present:
   a. Locate the parent Delegation (from `parent_chain` or local cache).
   b. Fully verify the parent (recursively — not just its signature, but all temporal, scope, and constraint checks).
   c. Confirm `principal` of this delegation equals `agent` of the parent.
   d. Confirm scope containment: this scope ⊆ parent scope.
   e. Confirm constraint inheritance: all parent constraints are present and equal-or-stricter.
   f. Confirm `max_depth` of parent > 0, and this delegation's `max_depth` < parent's `max_depth`.
   g. Confirm temporal containment: this `not_before` >= parent `not_before` AND this `not_after` <= parent `not_after`.
6. Check revocation status (see §7).

If any check fails, the delegation is INVALID.

When verifying a delegation chain as part of an action request, the verifier MUST additionally validate scope containment between each consecutive pair of delegations in the chain (not only between a delegation and its immediate parent).

---

## 5. Primitive 2: Anchor

### 5.1 Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `version` | uint8 | YES | `0x01`. |
| `type` | uint8 | YES | `0x02` = Anchor. |
| `id` | bytes(32) | YES | ObjectID. |
| `agent` | PublicKey | YES | The agent committing to this state. |
| `delegation_id` | bytes(32) | YES | ObjectID of the Delegation under which this agent is acting. |
| `state_entries` | []StateEntry | YES | Zero or more state commitments (see §5.2). |
| `created_at` | uint64 | YES | When the agent captured this state (Unix seconds). |
| `max_staleness` | uint64 | YES | Maximum acceptable age in seconds at execution time. |
| `contingency` | Contingency | YES | What to do if state is stale: `Abort` (0x01), `Retry` (0x02), `Escalate` (0x03). |
| `nonce` | bytes(16) | YES | Random nonce. |
| `signature` | Signature | YES | Agent's signature. |

### 5.2 State Entries

Each state entry represents a commitment to one piece of external state:

| Field | Type | Description |
|-------|------|-------------|
| `source_uri` | string | Identifies the system and endpoint (e.g., `https://api.airline.com/v2/prices`). |
| `state_hash` | bytes(32) | `H(state_data)` using the indicated hash function. |
| `hash_alg` | uint8 | Hash algorithm code from §2.2. |
| `label` | string | Human-readable description (e.g., `"flight_price_query"`). |

The anchor does not contain the raw state. It contains a hash commitment. The raw state may be stored separately and linked via the hash for audit purposes.

### 5.3 Anchor Verification

A verifier MUST:

1. Verify `signature` against `agent`.
2. Confirm `delegation_id` references a valid, non-expired, non-revoked Delegation whose `agent` matches this Anchor's `agent`.
3. Confirm `created_at` is not in the future. If it is, REJECT.
4. If the delegation has a `require_anchor_freshness` constraint, confirm `max_staleness` does not exceed it.

The verifier MUST additionally check actual state freshness at execution time by comparing `created_at + max_staleness` against the current time.

---

## 6. Primitive 3: Receipt

### 6.1 Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `version` | uint8 | YES | `0x01`. |
| `type` | uint8 | YES | `0x03` = Receipt. |
| `id` | bytes(32) | YES | ObjectID. |
| `executor` | PublicKey | YES | The executing system (NOT the agent). |
| `delegation_id` | bytes(32) | YES | ObjectID of the authorizing Delegation. |
| `anchor_id` | bytes(32) | YES | ObjectID of the state Anchor. |
| `action` | Action | YES | What was actually done (see §6.2). |
| `outcome` | Outcome | YES | `Success` (0x01), `Failure` (0x02), `Partial` (0x03). |
| `outcome_detail` | string | NO | Machine-readable detail (error code, partial result reference). |
| `executed_at` | uint64 | YES | Timestamp of execution. |
| `delegation_chain` | []bytes(32) | YES | Ordered list of Delegation ObjectIDs from root to leaf, for audit reconstruction. |
| `nonce` | bytes(16) | YES | Random nonce. |
| `metadata` | map | NO | Domain-specific fields. |
| `signature` | Signature | YES | Executor's signature. |

### 6.2 Action

| Field | Type | Description |
|-------|------|-------------|
| `scope_used` | ScopeAtom | The specific scope atom this action falls under. |
| `description` | string | Machine-readable action descriptor (domain-specific). |
| `value` | bytes | Opaque action payload hash or summary. |

### 6.3 Receipt Verification

A verifier MUST:

1. Verify `signature` against `executor`.
2. Confirm `delegation_id` and `anchor_id` reference valid objects.
3. Confirm `action.scope_used` is contained by the referenced Delegation's scope.
4. Confirm `executed_at` falls within the Delegation's temporal window.
5. If the Delegation has constraints, confirm the action does not violate them (e.g., `max_value`).

### 6.4 Self-Attestation Detection

The Receipt MUST be signed by the executor, not the agent. An agent MUST NOT issue Receipts for its own actions.

Verifiers MUST check that the receipt's executor public key does not match the `agent` public key of any delegation in the delegation chain. If the executor key matches any agent key in the chain, the receipt MUST be rejected as self-MAATtion.

Systems that are both agent and executor (self-executing agents) MUST use distinct keypairs for each role, and the executor key MUST be independently verifiable by third parties.

---

## 7. Revocation

### 7.1 Revocation Record

A principal may revoke a Delegation by issuing a signed revocation:

| Field | Type | Description |
|-------|------|-------------|
| `version` | uint8 | `0x01`. |
| `type` | uint8 | `0x04` = Revocation. |
| `delegation_id` | bytes(32) | ObjectID of the Delegation being revoked. |
| `revoked_at` | uint64 | Timestamp. |
| `reason` | RevocationReason | `Voluntary` (0x01), `KeyCompromise` (0x02), `PolicyChange` (0x03). |
| `principal` | PublicKey | Must match the Delegation's principal. |
| `signature` | Signature | Principal's signature. |

### 7.2 Revocation Verification

When processing a revocation, verifiers MUST:

1. Verify the revocation's signature against the `principal` field.
2. Confirm the revocation's `principal` matches the delegation's `principal`. If they do not match, REJECT. An entity cannot revoke another entity's delegations.

### 7.3 Propagation

When a Delegation is revoked, all sub-delegations derived from it are automatically invalid. Verifiers enforce this by walking the `parent_chain`: if any ancestor is revoked, the delegation is invalid.

### 7.4 Distribution

The protocol does not mandate a single revocation distribution mechanism. Implementations MAY use any combination of:

- **Short-lived delegations with renewal**: Primary mitigation. A delegation with a 1-hour lifetime limits the window of exploitation to 1 hour regardless of revocation latency.
- **Revocation lists**: Principals publish signed lists of revoked Delegation IDs. Verifiers poll or subscribe.
- **Inline revocation checks**: Verifiers query the principal's revocation endpoint before accepting.
- **Gossip**: Revocation records are propagated peer-to-peer.

**Tradeoff**: Shorter delegation lifetimes reduce revocation risk but increase renewal overhead. The protocol recommends delegation lifetimes no longer than 24 hours for high-value scopes, and no longer than 1 hour for financial operations.

### 7.5 Availability Attacks

If an attacker blocks revocation propagation, short-lived delegations are the primary defense. Verifiers SHOULD treat inability to check revocation status as grounds for rejection when the delegation's remaining lifetime exceeds a configurable threshold.

---

## 8. Composition Rules

### 8.1 Action Request

An action request is the bundle submitted to an executing system:

```
ActionRequest = {
  delegation:       Delegation,            // leaf delegation
  delegation_chain: []Delegation,          // full chain, root-to-leaf
  anchor:           Anchor,
  action_scope:     ScopeAtom,             // what the agent wants done
  domain:           string (optional),     // target domain for constraint enforcement
  value_claim:      ValueClaim (optional), // structured commitment to a per-action value (§8.1.1)
  action_value:     bytes (optional)       // opaque bytes baked into receipt (§8.1.2)
}
```

The `domain` field is required when the delegation chain contains `domain_allow` or `domain_deny` constraints. If such constraints are present and no domain is provided, the request MUST be rejected (fail closed).

The `value_claim` field is required when the delegation chain contains a `max_value` constraint. If such a constraint is present and no `value_claim` is provided, the request MUST be rejected (fail closed).

The `action_value` field is optional. When present, executors MUST copy it verbatim into the issued receipt's `Action.value` field. When absent, executors MAY choose what to put in `Action.value`; the convention established by reference implementations is to JSON-encode `value_claim` if present, else write empty bytes.

#### 8.1.1 ValueClaim

A `ValueClaim` represents the agent's structured commitment to the per-action value being authorized. It carries three fields:

```
ValueClaim = {
  currency: string,    // ISO 4217-ish; opaque to the protocol
  amount:   uint64,    // integer amount in minor units
  decimals: uint8      // number of decimal places implied by `amount`
}
```

`currency`, `amount`, and `decimals` together specify a single monetary value. For example, `{currency: "USD", amount: 1999, decimals: 2}` represents $19.99 USD. The protocol does not interpret `currency`; it compares strings byte-for-byte against the corresponding `max_value` constraint. `decimals` is part of the comparison so that integrators cannot accidentally compare different scales (e.g., a constraint specifying `amount: 1999, decimals: 2` and a claim specifying `amount: 199900, decimals: 4` represent the same monetary value but MUST NOT compare equal — `decimals` mismatch is a rejection).

Verifiers MUST NOT auto-convert between currencies or decimal scales.

The agent is responsible for binding the claim to the action it is requesting. The executing system is responsible for confirming the receipt's eventual `Action.value` matches the claim — this is the layered enforcement that makes value-bounded delegation cryptographically meaningful end-to-end.

#### 8.1.2 ActionValue

`action_value` is opaque to the protocol verifier. It exists to let agents commit to **arbitrary structured data** about the action being requested — recipient address lists, deploy targets, refund order IDs, query result hashes, anything an integrator's resource needs to inspect downstream. The protocol does not prescribe a shape; the SDK and integrator agree on encoding (JSON, CBOR, MessagePack, custom).

Executors that mint receipts MUST handle `action_value` as follows:

1. If `action_value` is present in the request, the executor MUST copy its bytes verbatim into `Receipt.action.value` of the issued receipt. The executor MUST NOT modify, re-encode, or interpret the bytes.
2. If `action_value` is absent and `value_claim` is present, the established convention is to JSON-encode `value_claim` and place those bytes into `Receipt.action.value`. This is a convention, not a protocol requirement.
3. If both are absent, `Receipt.action.value` is empty bytes.

`action_value` and `value_claim` serve different purposes: `value_claim` is an enforcement input consumed by the verifier (for `max_value` checks); `action_value` is a commitment passed through to the resource. Both may be present in the same request. When both are present, `action_value` determines `Receipt.action.value` and `value_claim` is still consulted for `max_value` enforcement.

The verifier does NOT validate `action_value`. The resource is responsible for parsing it and matching it against its own state. This matches the layered-enforcement pattern described in §8.1.1: the protocol enforces what's signed; the resource enforces what's actual.

### 8.2 Mandatory Verification

An executing system receiving an ActionRequest MUST:

1. Fully verify every delegation in the chain (§4.4) — not just signatures, but temporal, scope, and constraint checks.
2. Validate scope containment between each consecutive pair of delegations in the chain.
3. Verify the anchor (§5.3), including future-timestamp rejection.
4. Confirm the requested action's scope is contained by the leaf delegation's scope.
5. Enforce all constraints (§4.2.1). Note specifically: `max_value` requires `value_claim` and `domain_allow`/`domain_deny` require `domain`. Missing required fields → REJECT.
6. Confirm anchor freshness: `anchor.created_at + anchor.max_staleness >= now`.
7. Check revocation status of every delegation in the chain.
8. Check for replay (§8.4).

If ANY check fails, the system MUST reject the request. This is the protocol, not a recommendation.

### 8.3 Receipt Issuance

After executing (or rejecting) an action, the executing system MUST issue a Receipt. Receipts MUST be issued for failures as well as successes — the audit trail must be complete.

### 8.4 Replay Prevention

An executing system MUST reject an ActionRequest if it has seen the same `(delegation.nonce, anchor.nonce)` pair before.

The nonce cache MUST associate each entry with the delegation's `not_after` timestamp. Entries whose associated delegation has expired MAY be evicted. This prevents unbounded memory growth in long-running verifiers while maintaining replay protection for the duration of the delegation's validity.

Implementations MUST prune expired nonce entries before processing each request.

---

## 9. Serialization

### 9.1 Canonical Signing Payload

The canonical signing payload is the byte sequence over which signatures are computed and from which ObjectIDs are derived. It contains all fields of an object except `id` and `signature`.

The canonical signing payload begins with:

```
VERSION (1 byte)
TYPE (1 byte)
```

followed by type-specific fields in the order specified by each primitive's field table.

Variable-length fields are encoded as:

```
FIELD_LENGTH (4 bytes, big-endian) || FIELD_DATA
```

Fixed-length fields (public keys, hashes, timestamps, nonces) are encoded bare in the order specified.

Lists are encoded as:

```
COUNT (4 bytes, big-endian) || ITEM_1 || ITEM_2 || ...
```

Maps are encoded as sorted-by-key lists of `(key, value)` pairs, both length-prefixed.

Public keys are encoded as:

```
ALGORITHM (1 byte) || KEY_DATA (variable, algorithm-dependent)
```

Optional fields that are absent are encoded as a single `0x00` byte. Present optional fields are prefixed with `0x01`.

#### 9.1.1 Constraint Serialization

Constraints are serialized using a discriminator byte per variant, followed by the variant's fields in a fixed binary format:

| Discriminator | Type | Fields |
|---------------|------|--------|
| `0x01` | MaxValue | `string(currency) \|\| uint64(amount) \|\| uint8(decimals)` |
| `0x02` | MaxRate | `uint32(count) \|\| uint64(period_seconds)` |
| `0x03` | DomainAllow | `uint32(count) \|\| string[](domains)` |
| `0x04` | DomainDeny | `uint32(count) \|\| string[](domains)` |
| `0x05` | RequireAnchorFreshness | `uint64(max_age_seconds)` |
| `0x06` | RequireHumanConfirm | `string(threshold)` |
| `0x07` | Custom | `string(type_uri) \|\| bytes(value)` |

This format is fully deterministic. Implementations MUST NOT use JSON or other text-based serialization for canonical constraint encoding, as text serializers do not guarantee deterministic output across implementations.

### 9.2 Binary Transport Format

The binary transport format includes the canonical signing payload plus the `id` and `signature` fields, enabling a complete object to be transmitted and reconstructed:

```
CANONICAL_SIGNING_PAYLOAD
OBJECT_ID (32 bytes)
SIGNATURE_ALGORITHM (1 byte)
SIGNATURE_LENGTH (4 bytes, big-endian) || SIGNATURE_DATA
```

Implementations SHOULD provide serialization and deserialization for the binary transport format for all four object types.

### 9.3 Transport Envelope

For transport identification, the binary transport format MAY be wrapped in an envelope:

```
MAGIC (4 bytes): 0x4D 0x41 0x41 0x54 ("MAAT")
VERSION (1 byte)
TYPE (1 byte)
LENGTH (4 bytes, big-endian): length of the binary transport payload
PAYLOAD: binary transport format bytes
```

The MAGIC bytes serve as a format identifier for systems that need to recognize MAAT objects in a stream. The envelope is NOT part of the signing payload.

### 9.4 Human-Readable Format (JSON)

The JSON format uses the following conventions:

- Binary data (keys, hashes, signatures, nonces) is encoded as unpadded base64url (RFC 4648 §5).
- Timestamps are integers (Unix seconds).
- Enumerations (`Contingency`, `Outcome`, `RevocationReason`) are serialized as their symbolic names.
- The envelope is:

```json
{
  "MAAT": "0.1.1",
  "type": "delegation",
  "id": "<base64url>",
  "payload": { ... },
  "signature": {
    "algorithm": "ed25519",
    "public_key": "<base64url>",
    "value": "<base64url>"
  }
}
```

### 9.5 Self-Description

Every serialized object — binary or JSON — is self-describing. A parser encountering an MAAT object can determine:

1. That it is an MAAT object (magic bytes in envelope or `"maat"` key in JSON).
2. Its version.
3. Its type (Delegation, Anchor, Receipt, Revocation).
4. How to verify it (the signature algorithm and public key are embedded).

No external context is required beyond the relevant public keys.

### 9.6 Transport

The protocol is transport-agnostic. Objects may be transmitted over HTTPS, gRPC, message queues, email, QR codes, NFC, USB, or any other channel. The only requirement is that the serialized bytes arrive intact. Integrity is ensured by the embedded signatures, not the transport.

---

## 10. Version Negotiation

### 10.1 Rules

- The `version` field is present in every object.
- A verifier that encounters an unknown version MUST reject the object (fail closed).
- A verifier that encounters a known version with unknown fields MUST ignore unknown fields for verification purposes but MUST preserve them when forwarding.
- Future versions MUST NOT change the semantics of existing fields. They may add fields.
- The version/type byte positions at the start of the canonical signing payload are permanent and will never change.

---

## 11. Worked Example: Flight Booking

This section walks through the completeness test scenario.

### Step 1: Human issues Delegation to AI Agent

```json
{
  "maat": "0.1.1",
  "type": "delegation",
  "payload": {
    "principal": "human_pub_key_b64",
    "agent": "ai_agent_pub_key_b64",
    "scope": {
      "grant": ["travel:booking:search", "travel:booking:purchase"],
      "deny": []
    },
    "constraints": [
      { "type": "max_value", "currency": "USD", "amount": 50000, "decimals": 2 },
      { "type": "domain_allow", "domains": ["preferred-airline.com"] },
      { "type": "require_anchor_freshness", "max_age_seconds": 300 }
    ],
    "not_before": 1744300800,
    "not_after": 1744387200,
    "max_depth": 1,
    "nonce": "random_16_bytes_b64"
  },
  "signature": { "algorithm": "ed25519", "public_key": "human_pub_key_b64", "value": "sig_b64" }
}
```

### Step 2: AI Agent searches and creates Anchor

The agent queries the airline pricing API and commits to the result:

```json
{
  "maat": "0.1.1",
  "type": "anchor",
  "payload": {
    "agent": "ai_agent_pub_key_b64",
    "delegation_id": "delegation_object_id_b64",
    "state_entries": [
      {
        "source_uri": "https://api.preferred-airline.com/v2/flights?route=SFO-JFK&date=2026-04-15",
        "state_hash": "hash_of_price_response_b64",
        "hash_alg": 1,
        "label": "flight_price_sfo_jfk"
      }
    ],
    "created_at": 1744301100,
    "max_staleness": 300,
    "contingency": "Abort",
    "nonce": "random_b64"
  },
  "signature": { "algorithm": "ed25519", "public_key": "ai_agent_pub_key_b64", "value": "sig_b64" }
}
```

### Step 3: AI Agent sub-delegates to Payment Agent

```json
{
  "maat": "0.1.1",
  "type": "delegation",
  "payload": {
    "principal": "ai_agent_pub_key_b64",
    "agent": "payment_agent_pub_key_b64",
    "scope": {
      "grant": ["travel:booking:purchase"],
      "deny": []
    },
    "constraints": [
      { "type": "max_value", "currency": "USD", "amount": 50000, "decimals": 2 },
      { "type": "max_rate", "count": 1, "period_seconds": 86400 },
      { "type": "domain_allow", "domains": ["preferred-airline.com"] },
      { "type": "require_anchor_freshness", "max_age_seconds": 300 }
    ],
    "not_before": 1744301100,
    "not_after": 1744387200,
    "max_depth": 0,
    "parent_id": "parent_delegation_id_b64",
    "nonce": "random_b64"
  },
  "signature": { "algorithm": "ed25519", "public_key": "ai_agent_pub_key_b64", "value": "sig_b64" }
}
```

Note: scope narrowed (only `purchase`, not `search`), `max_rate` added (single transaction), `max_depth` = 0 (no further sub-delegation).

### Step 4: Payment Agent submits ActionRequest to Airline

The airline system receives the full bundle: root delegation, sub-delegation, anchor, action scope, and target domain. It:

1. Fully verifies every delegation in the chain (signatures, temporal bounds, scope, constraints).
2. Validates scope containment between consecutive chain members.
3. Verifies the anchor signature and confirms `created_at` is not in the future.
4. Checks anchor freshness.
5. Enforces `domain_allow` (domain = "preferred-airline.com" — matches).
6. Enforces `max_rate` (first invocation — passes).
7. Confirms the action scope is permitted.
8. Checks for replay.
9. Executes the charge.

### Step 5: Airline issues Receipt

```json
{
  "maat": "0.1.1",
  "type": "receipt",
  "payload": {
    "executor": "airline_system_pub_key_b64",
    "delegation_id": "sub_delegation_id_b64",
    "anchor_id": "anchor_id_b64",
    "action": {
      "scope_used": "travel:booking:purchase",
      "description": "flight_purchase",
      "value": "hash_of_ticket_details_b64"
    },
    "outcome": "Success",
    "executed_at": 1744301200,
    "delegation_chain": ["root_delegation_id_b64", "sub_delegation_id_b64"],
    "nonce": "random_b64"
  },
  "signature": { "algorithm": "ed25519", "public_key": "airline_system_pub_key_b64", "value": "sig_b64" }
}
```

The verifier confirms the executor key does not match any agent key in the chain (self-attestation check).

### Step 6: Revocation (12 hours later)

The human issues a signed Revocation for the root delegation. The verifier confirms the revocation's principal matches the root delegation's principal before accepting. Any subsequent ActionRequest referencing it (or any sub-delegation derived from it) fails verification.

### Step 7: Audit (1 week later)

An auditor collects the Receipt. From it, the auditor can:

1. Identify the full delegation chain via `delegation_chain`.
2. Retrieve each Delegation and verify the chain.
3. Retrieve the Anchor and confirm what state the agent committed to.
4. Confirm the action was within scope and constraints.
5. Confirm the executor (airline) signed the receipt and is not any agent in the chain.
6. Confirm the revocation occurred after execution (action was legitimate at time of execution).

The entire history is reconstructable from receipts and the objects they reference.

---

## 12. Security Considerations

### 12.1 Scope Creep Through Composition

Agents A and B may individually hold benign permissions that combine to produce an unauthorized outcome. The protocol cannot prevent all compositional attacks, but constraints (particularly `domain_allow`, `max_rate`, and `max_value`) provide tools for principals to limit combinatorial risk. Implementers SHOULD analyze compositional scope interactions when issuing delegations.

### 12.2 Stale Anchor Exploitation

The `max_staleness` field and `require_anchor_freshness` constraint bound the window. Executing systems SHOULD independently verify state when possible. The anchor ensures that if stale state is acted upon, the agent's belief at time of action is provably recorded. Anchors with `created_at` in the future MUST be rejected.

### 12.3 Delegation Laundering

The `parent_chain` field and the `delegation_chain` in receipts ensure the full provenance is always available. Verifiers MUST walk the entire chain and fully verify each delegation — not merely check signatures. The root principal is always identifiable.

### 12.4 Replay Attacks

Nonces on delegations and anchors, combined with temporal bounds and the TTL-bounded nonce cache requirement (§8.4), prevent replay. The nonce cache uses delegation expiry times for TTL-based eviction, preventing unbounded memory growth.

### 12.5 Key Compromise

Revocation records with `reason = KeyCompromise` signal forensic reviewers. Post-hoc analysis can distinguish authorized from unauthorized use by comparing receipts against the principal's known-good action history. The protocol enables this analysis but does not automate it.

Revocation verification (§7.2) ensures that only the delegation's principal can revoke it. An attacker who compromises a different key cannot issue revocations for delegations they did not create.

### 12.6 Revocation Availability

Short-lived delegations are the primary defense. See §7.5.

### 12.7 Self-Attestation

Self-attestation — where an agent signs its own receipt — collapses the trust model. The protocol prevents this by requiring that the executor key differ from every agent key in the delegation chain (§6.4). Verifiers MUST enforce this check.

### 12.8 Fail-Closed Constraints

Constraints that cannot be automatically verified (`require_human_confirm`, `custom`) cause the verifier to reject the request. This prevents constraint bypass through the introduction of unrecognized constraint types. The fail-closed principle ensures that the protocol's safety properties degrade conservatively.

---

## 13. Implementation Requirements

### 13.1 Reference Implementation

A reference implementation in Rust is specified as a companion artifact. It MUST:

- Be a single crate with no required runtime dependencies beyond `ed25519-dalek`, `sha2`, `serde`, `serde_json`, `rand`, `base64`, and `thiserror`.
- Define a `Signer` trait abstracting signature production, with `Keypair` as the default in-memory implementation.
- Expose builder patterns for all primitives with signing deferred to build time.
- Support both binary and JSON serialization, including round-trip binary transport.
- Be auditable in under one week by a single experienced engineer.

### 13.2 Test Vectors

The specification includes a companion test vector file containing at least 200 test cases covering:

- Valid delegation creation and verification.
- Delegation chain verification (depth 1–5).
- Scope containment (positive and negative cases, with denials).
- Scope atom validation (valid and invalid formats).
- Constraint inheritance validation.
- Constraint enforcement (domain, rate, freshness, fail-closed).
- Temporal boundary enforcement.
- Anchor verification with various staleness conditions.
- Anchor future-timestamp rejection.
- Receipt verification including self-attestation detection.
- Revocation, including principal matching.
- Replay rejection with TTL-bounded nonce eviction.
- Unknown version rejection.
- Malformed object rejection.
- JSON and binary serialization roundtrips.
- Canonical byte determinism.

A deterministic test vector generator produces a JSON file from fixed seeds and timestamps, enabling cross-language validation.

### 13.3 Zero-Infrastructure Mode

Two parties with only the library and their own keypairs MUST be able to:

1. Generate Ed25519 keypairs (from random or deterministic seeds).
2. Issue a Delegation from party A to party B.
3. Have party B create an Anchor.
4. Simulate execution and have party A (acting as executor) issue a Receipt.
5. Verify all objects offline.

No servers, no registration, no DNS, no network.

A CLI tool provides this mode: `maat keygen`, `maat delegate`, `maat verify`, `maat inspect`, `maat revoke`.

---

## 14. Embedding Guides

### 14.1 Cloud API Gateways

API gateways are the natural enforcement point. Integration:

1. Accept MAAT ActionRequests as a standard header or request wrapper, including target domain.
2. Verify the delegation chain, anchor, and all constraints before forwarding to the backend.
3. Issue Receipts for every processed request (success or failure).
4. Maintain a TTL-bounded nonce cache and revocation cache.
5. Enforce rate limits, domain restrictions, and freshness constraints.
6. Expose a revocation-check endpoint that agents can query.

### 14.2 AI Agent Frameworks

Agent frameworks are delegation consumers and anchor producers. Integration:

1. Accept Delegations as part of agent initialization.
2. Automatically produce Anchors before any external action (wrap API calls).
3. Support sub-delegation when spawning child agents, enforcing attenuation.
4. Validate scope atoms at delegation creation time.
5. Store received Receipts for audit trail.
6. Respect `max_depth` and refuse to sub-delegate when depth is exhausted.

### 14.3 Financial Transaction Systems

Financial systems are executing systems and receipt issuers. Integration:

1. Require MAAT ActionRequests for all agent-initiated transactions.
2. Enforce `max_value` and `max_rate` constraints at the transaction layer.
3. Enforce `domain_allow` and `domain_deny` constraints.
4. Issue Receipts with detailed `outcome_detail` for regulatory compliance.
5. Perform self-attestation checks before issuing receipts.
6. Maintain comprehensive Receipt archives.
7. Verify revocation principal matching before accepting revocations.

---

## 15. IANA-Style Registry

The protocol defines the following registries for future extensibility. Until a governing body is established, the specification maintainers manage these registries.

- **Algorithm Registry** (§2.1, §2.2): Signature and hash algorithm codes.
- **Constraint Type Registry** (§4.2): Constraint discriminator codes `0x01`–`0x07`. Codes `0x08`–`0xFF` reserved.
- **Object Type Registry**: `0x01` Delegation, `0x02` Anchor, `0x03` Receipt, `0x04` Revocation. Codes `0x05`–`0xFF` reserved.

New entries require a specification and at least one interoperable implementation.

---

## Appendix A: Canonical Field Ordering

The canonical signing payload encodes fields in the following order. The `id` and `signature` fields are excluded — they are computed from the canonical payload.

### Delegation
`version || type || principal || agent || scope || constraints || not_before || not_after || max_depth || parent_id || nonce || metadata`

### Anchor
`version || type || agent || delegation_id || state_entries || created_at || max_staleness || contingency || nonce`

### Receipt
`version || type || executor || delegation_id || anchor_id || action || outcome || outcome_detail || executed_at || delegation_chain || nonce || metadata`

### Revocation
`version || type || delegation_id || revoked_at || reason || principal`

Optional fields that are absent are encoded as a single `0x00` byte. Present optional fields are prefixed with `0x01` followed by the field value.

---

## Appendix B: Public Key Encoding

A PublicKey is serialized as:

```
ALGORITHM (1 byte) || KEY_DATA (variable, algorithm-dependent)
```

For Ed25519: 1 + 32 = 33 bytes.

## Appendix C: Signature Encoding

A Signature is serialized as:

```
ALGORITHM (1 byte) || SIG_LENGTH (4 bytes, big-endian) || SIG_DATA
```

For Ed25519: 1 + 4 + 64 = 69 bytes.

## Appendix D: Binary Transport Format

The binary transport format appends the `id` and `signature` to the canonical signing payload:

```
CANONICAL_SIGNING_PAYLOAD (variable)
OBJECT_ID (32 bytes)
SIGNATURE_ALGORITHM (1 byte)
SIGNATURE_LENGTH (4 bytes, big-endian)
SIGNATURE_DATA (variable)
```

This format enables complete objects to be serialized, transmitted, and deserialized without any external context. Implementations SHOULD provide `to_bytes()` and `from_bytes()` methods for all object types.