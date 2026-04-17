# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
