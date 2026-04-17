use crate::anchor::Anchor;
use crate::delegation::Delegation;
use crate::receipt::Receipt;
use crate::revocation::Revocation;
use crate::types::*;

/// Write a u64 big-endian
fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Write a u32 big-endian
fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Write a length-prefixed byte slice
fn write_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    assert!(
        data.len() <= u32::MAX as usize,
        "data too large for canonical encoding ({} bytes)",
        data.len()
    );
    write_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
}

/// Write a length-prefixed string
fn write_string(buf: &mut Vec<u8>, s: &str) {
    write_bytes(buf, s.as_bytes());
}

/// Write a PublicKey
fn write_public_key(buf: &mut Vec<u8>, pk: &PublicKey) {
    buf.push(pk.algorithm as u8);
    buf.extend_from_slice(&pk.key_data);
}

/// Write a ScopeExpr
fn write_scope(buf: &mut Vec<u8>, scope: &crate::scope::ScopeExpr) {
    write_u32(buf, scope.grant.len() as u32);
    for g in &scope.grant {
        write_string(buf, g);
    }
    write_u32(buf, scope.deny.len() as u32);
    for d in &scope.deny {
        write_string(buf, d);
    }
}

/// Write constraints list using explicit binary format per variant.
///
/// Each constraint is serialized as: discriminator byte || fields.
/// This replaces the previous JSON-based serialization which was NOT
/// guaranteed to be deterministic across serde_json versions.
fn write_constraints(buf: &mut Vec<u8>, constraints: &[Constraint]) {
    write_u32(buf, constraints.len() as u32);
    for c in constraints {
        match c {
            Constraint::MaxValue {
                currency,
                amount,
                decimals,
            } => {
                buf.push(0x01);
                write_string(buf, currency);
                write_u64(buf, *amount);
                buf.push(*decimals);
            }
            Constraint::MaxRate {
                count,
                period_seconds,
            } => {
                buf.push(0x02);
                write_u32(buf, *count);
                write_u64(buf, *period_seconds);
            }
            Constraint::DomainAllow { domains } => {
                buf.push(0x03);
                write_u32(buf, domains.len() as u32);
                for d in domains {
                    write_string(buf, d);
                }
            }
            Constraint::DomainDeny { domains } => {
                buf.push(0x04);
                write_u32(buf, domains.len() as u32);
                for d in domains {
                    write_string(buf, d);
                }
            }
            Constraint::RequireAnchorFreshness { max_age_seconds } => {
                buf.push(0x05);
                write_u64(buf, *max_age_seconds);
            }
            Constraint::RequireHumanConfirm { threshold } => {
                buf.push(0x06);
                write_string(buf, threshold);
            }
            Constraint::Custom { type_uri, value } => {
                buf.push(0x07);
                write_string(buf, type_uri);
                write_bytes(buf, value);
            }
        }
    }
}

/// Write a Metadata map (sorted by key)
fn write_metadata(buf: &mut Vec<u8>, m: &Metadata) {
    write_u32(buf, m.len() as u32);
    for (k, v) in m {
        write_string(buf, k);
        write_string(buf, v);
    }
}

/// Write an ObjectId
fn write_object_id(buf: &mut Vec<u8>, id: &ObjectId) {
    buf.extend_from_slice(&id.0);
}

/// Write optional ObjectId
fn write_optional_object_id(buf: &mut Vec<u8>, id: &Option<ObjectId>) {
    match id {
        Some(id) => {
            buf.push(0x01);
            write_object_id(buf, id);
        }
        None => {
            buf.push(0x00);
        }
    }
}

/// Write Nonce
fn write_nonce(buf: &mut Vec<u8>, n: &Nonce) {
    buf.extend_from_slice(&n.0);
}

/// Canonical bytes for Delegation (excludes id and signature).
/// Field order per spec Appendix A: version || type || principal || agent || scope || ...
pub fn canonical_delegation_bytes(d: &Delegation) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    buf.push(d.version);
    buf.push(d.obj_type);
    write_public_key(&mut buf, &d.principal);
    write_public_key(&mut buf, &d.agent);
    write_scope(&mut buf, &d.scope);
    write_constraints(&mut buf, &d.constraints);
    write_u64(&mut buf, d.not_before);
    write_u64(&mut buf, d.not_after);
    buf.push(d.max_depth);
    write_optional_object_id(&mut buf, &d.parent_id);
    write_nonce(&mut buf, &d.nonce);
    write_metadata(&mut buf, &d.metadata);
    buf
}

/// Canonical bytes for Anchor (excludes id and signature).
pub fn canonical_anchor_bytes(a: &Anchor) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.push(a.version);
    buf.push(a.obj_type);
    write_public_key(&mut buf, &a.agent);
    write_object_id(&mut buf, &a.delegation_id);
    // State entries
    write_u32(&mut buf, a.state_entries.len() as u32);
    for se in &a.state_entries {
        write_string(&mut buf, &se.source_uri);
        write_bytes(&mut buf, &se.state_hash);
        buf.push(se.hash_alg as u8);
        write_string(&mut buf, &se.label);
    }
    write_u64(&mut buf, a.created_at);
    write_u64(&mut buf, a.max_staleness);
    buf.push(a.contingency as u8);
    write_nonce(&mut buf, &a.nonce);
    buf
}

/// Canonical bytes for Receipt (excludes id and signature).
pub fn canonical_receipt_bytes(r: &Receipt) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    buf.push(r.version);
    buf.push(r.obj_type);
    write_public_key(&mut buf, &r.executor);
    write_object_id(&mut buf, &r.delegation_id);
    write_object_id(&mut buf, &r.anchor_id);
    // Action
    write_string(&mut buf, &r.action.scope_used);
    write_string(&mut buf, &r.action.description);
    write_bytes(&mut buf, &r.action.value);
    buf.push(r.outcome as u8);
    match &r.outcome_detail {
        Some(s) => {
            buf.push(0x01);
            write_string(&mut buf, s);
        }
        None => {
            buf.push(0x00);
        }
    }
    write_u64(&mut buf, r.executed_at);
    // Delegation chain
    write_u32(&mut buf, r.delegation_chain.len() as u32);
    for id in &r.delegation_chain {
        write_object_id(&mut buf, id);
    }
    write_nonce(&mut buf, &r.nonce);
    write_metadata(&mut buf, &r.metadata);
    buf
}

/// Canonical bytes for Revocation (excludes id and signature).
pub fn canonical_revocation_bytes(r: &Revocation) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.push(r.version);
    buf.push(r.obj_type);
    write_object_id(&mut buf, &r.delegation_id);
    write_u64(&mut buf, r.revoked_at);
    buf.push(r.reason as u8);
    write_public_key(&mut buf, &r.principal);
    buf
}

// Binary Transport Serialization

pub trait BinaryTransport {
    fn to_bytes(&self) -> Vec<u8>;
    fn from_bytes(data: &[u8]) -> Result<Self> where Self: Sized;
}

pub struct Deserializer<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Deserializer<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&self.data[self.pos..self.pos+4]);
        self.pos += 4;
        Ok(u32::from_be_bytes(buf))
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        if self.pos + 8 > self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.data[self.pos..self.pos+8]);
        self.pos += 8;
        Ok(u64::from_be_bytes(buf))
    }

    pub fn read_bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if self.pos + len > self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let mut vec = vec![0; len];
        vec.copy_from_slice(&self.data[self.pos..self.pos+len]);
        self.pos += len;
        Ok(vec)
    }

    pub fn read_string(&mut self) -> Result<String> {
        let vec = self.read_bytes()?;
        String::from_utf8(vec).map_err(|_| MaatError::Crypto("Invalid UTF8".into()))
    }

    pub fn read_public_key(&mut self) -> Result<PublicKey> {
        let alg = self.read_u8()?;
        let alg = match alg {
            0 => SignatureAlgorithm::Ed25519,
            _ => return Err(MaatError::Crypto("Unknown algorithm".into())),
        };
        // Ed25519 keys are always 32 bytes in MAAT currently. We should probably encode length eventually, but for now fixed.
        if self.pos + 32 > self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let mut key_data = vec![0u8; 32];
        key_data.copy_from_slice(&self.data[self.pos..self.pos+32]);
        self.pos += 32;
        Ok(PublicKey { algorithm: alg, key_data })
    }

    pub fn read_object_id(&mut self) -> Result<ObjectId> {
        if self.pos + 32 > self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&self.data[self.pos..self.pos+32]);
        self.pos += 32;
        Ok(ObjectId(id))
    }
    
    pub fn read_signature(&mut self) -> Result<Signature> {
        let alg = self.read_u8()?;
        let alg = match alg {
            0 => SignatureAlgorithm::Ed25519,
            _ => return Err(MaatError::Crypto("Unknown SignatureAlgorithm".into())),
        };
        let value = self.read_bytes()?;
        Ok(Signature { algorithm: alg, value })
    }
    
    pub fn read_nonce(&mut self) -> Result<Nonce> {
        if self.pos + 16 > self.data.len() {
            return Err(MaatError::Crypto("EOF".into()));
        }
        let mut n = [0u8; 16];
        n.copy_from_slice(&self.data[self.pos..self.pos+16]);
        self.pos += 16;
        Ok(Nonce(n))
    }
}

impl<'a> Deserializer<'a> {
    pub fn read_scope(&mut self) -> Result<crate::scope::ScopeExpr> {
        let n_grant = self.read_u32()?;
        let mut grant = Vec::new();
        for _ in 0..n_grant { grant.push(self.read_string()?); }
        let n_deny = self.read_u32()?;
        let mut deny = Vec::new();
        for _ in 0..n_deny { deny.push(self.read_string()?); }
        Ok(crate::scope::ScopeExpr { grant, deny })
    }

    pub fn read_constraints(&mut self) -> Result<Vec<Constraint>> {
        let len = self.read_u32()?;
        let mut c = Vec::new();
        for _ in 0..len {
            let disc = self.read_u8()?;
            match disc {
                0x01 => c.push(Constraint::MaxValue { currency: self.read_string()?, amount: self.read_u64()?, decimals: self.read_u8()? }),
                0x02 => c.push(Constraint::MaxRate { count: self.read_u32()?, period_seconds: self.read_u64()? }),
                0x03 => {
                    let dlen = self.read_u32()?;
                    let mut domains = Vec::new();
                    for _ in 0..dlen { domains.push(self.read_string()?); }
                    c.push(Constraint::DomainAllow { domains });
                },
                0x04 => {
                    let dlen = self.read_u32()?;
                    let mut domains = Vec::new();
                    for _ in 0..dlen { domains.push(self.read_string()?); }
                    c.push(Constraint::DomainDeny { domains });
                },
                0x05 => c.push(Constraint::RequireAnchorFreshness { max_age_seconds: self.read_u64()? }),
                0x06 => c.push(Constraint::RequireHumanConfirm { threshold: self.read_string()? }),
                0x07 => c.push(Constraint::Custom { type_uri: self.read_string()?, value: self.read_bytes()? }),
                _ => return Err(MaatError::Crypto("Unknown Constraint".into())),
            }
        }
        Ok(c)
    }

    pub fn read_metadata(&mut self) -> Result<Metadata> {
        let len = self.read_u32()?;
        let mut m = std::collections::BTreeMap::new();
        for _ in 0..len {
            m.insert(self.read_string()?, self.read_string()?);
        }
        Ok(m)
    }
}

impl BinaryTransport for Delegation {
    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = canonical_delegation_bytes(self);
        write_object_id(&mut buf, &self.id);
        buf.push(self.signature.algorithm as u8);
        write_bytes(&mut buf, &self.signature.value);
        buf
    }
    
    fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut dec = Deserializer::new(data);
        Ok(Delegation {
            version: dec.read_u8()?,
            obj_type: dec.read_u8()?,
            principal: dec.read_public_key()?,
            agent: dec.read_public_key()?,
            scope: dec.read_scope()?,
            constraints: dec.read_constraints()?,
            not_before: dec.read_u64()?,
            not_after: dec.read_u64()?,
            max_depth: dec.read_u8()?,
            parent_id: match dec.read_u8()? {
                0 => None,
                1 => Some(dec.read_object_id()?),
                _ => return Err(MaatError::Crypto("Invalid Option byte".into())),
            },
            nonce: dec.read_nonce()?,
            metadata: dec.read_metadata()?,
            id: dec.read_object_id()?,
            signature: dec.read_signature()?,
            parent_chain: None,
        })
    }
}

impl BinaryTransport for Anchor {
    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = canonical_anchor_bytes(self);
        write_object_id(&mut buf, &self.id);
        buf.push(self.signature.algorithm as u8);
        write_bytes(&mut buf, &self.signature.value);
        buf
    }
    
    fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut dec = Deserializer::new(data);
        let version = dec.read_u8()?;
        let obj_type = dec.read_u8()?;
        let agent = dec.read_public_key()?;
        let delegation_id = dec.read_object_id()?;
        let slen = dec.read_u32()?;
        let mut state_entries = Vec::new();
        for _ in 0..slen {
            let source_uri = dec.read_string()?;
            let state_hash = dec.read_bytes()?;
            let halg = dec.read_u8()?;
            let hash_alg = match halg {
                0 => HashAlgorithm::Sha256,
                _ => return Err(MaatError::Crypto("Unknown HashAlgorithm".into())),
            };
            let label = dec.read_string()?;
            state_entries.push(StateEntry { source_uri, state_hash, hash_alg, label });
        }
        let created_at = dec.read_u64()?;
        let max_staleness = dec.read_u64()?;
        let ctg = dec.read_u8()?;
        let contingency = match ctg {
            1 => Contingency::Abort,
            2 => Contingency::Retry,
            3 => Contingency::Escalate,
            _ => return Err(MaatError::Crypto("Unknown Contingency".into())),
        };
        let nonce = dec.read_nonce()?;
        let id = dec.read_object_id()?;
        let signature = dec.read_signature()?;
        Ok(Anchor {
            version, obj_type, id, agent, delegation_id, state_entries,
            created_at, max_staleness, contingency, nonce, signature
        })
    }
}

impl BinaryTransport for Receipt {
    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = canonical_receipt_bytes(self);
        write_object_id(&mut buf, &self.id);
        buf.push(self.signature.algorithm as u8);
        write_bytes(&mut buf, &self.signature.value);
        buf
    }
    
    fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut dec = Deserializer::new(data);
        let version = dec.read_u8()?;
        let obj_type = dec.read_u8()?;
        let executor = dec.read_public_key()?;
        let delegation_id = dec.read_object_id()?;
        let anchor_id = dec.read_object_id()?;
        let scope_used = dec.read_string()?;
        let description = dec.read_string()?;
        let value = dec.read_bytes()?;
        let otc = dec.read_u8()?;
        let outcome = match otc {
            1 => Outcome::Success,
            2 => Outcome::Partial,
            3 => Outcome::Failure,
            _ => return Err(MaatError::Crypto("Unknown Outcome".into())),
        };
        let has_detail = dec.read_u8()?;
        let outcome_detail = if has_detail == 1 { Some(dec.read_string()?) } else { None };
        let executed_at = dec.read_u64()?;
        let clen = dec.read_u32()?;
        let mut delegation_chain = Vec::new();
        for _ in 0..clen { delegation_chain.push(dec.read_object_id()?); }
        let nonce = dec.read_nonce()?;
        let metadata = dec.read_metadata()?;
        let id = dec.read_object_id()?;
        let signature = dec.read_signature()?;
        Ok(Receipt {
            version, obj_type, id, executor, delegation_id, anchor_id,
            action: Action { scope_used, description, value },
            outcome, outcome_detail, executed_at, delegation_chain, nonce, metadata, signature
        })
    }
}

impl BinaryTransport for Revocation {
    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = canonical_revocation_bytes(self);
        write_object_id(&mut buf, &self.id);
        buf.push(self.signature.algorithm as u8);
        write_bytes(&mut buf, &self.signature.value);
        buf
    }
    
    fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut dec = Deserializer::new(data);
        let version = dec.read_u8()?;
        let obj_type = dec.read_u8()?;
        let delegation_id = dec.read_object_id()?;
        let revoked_at = dec.read_u64()?;
        let rsn = dec.read_u8()?;
        let reason = match rsn {
            1 => RevocationReason::Voluntary,
            2 => RevocationReason::KeyCompromise,
            3 => RevocationReason::PolicyChange,
            _ => return Err(MaatError::Crypto("Unknown Reason".into())),
        };
        let principal = dec.read_public_key()?;
        let id = dec.read_object_id()?;
        let signature = dec.read_signature()?;
        Ok(Revocation {
            version, obj_type, id, delegation_id, revoked_at, reason, principal, signature
        })
    }
}
