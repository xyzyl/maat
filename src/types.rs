use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol version
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Magic bytes: "MAAT"
pub const MAGIC: [u8; 4] = [0x4D, 0x41, 0x41, 0x54];

/// Object type codes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ObjectType {
    Delegation = 0x01,
    Anchor = 0x02,
    Receipt = 0x03,
    Revocation = 0x04,
}

/// Signature algorithm codes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    Ed25519 = 0x01,
    Ed448 = 0x02,
    MlDsa65 = 0x03,
}

/// Hash algorithm codes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum HashAlgorithm {
    Sha256 = 0x01,
    Blake3 = 0x02,
    Sha3_256 = 0x03,
}

/// Contingency action for stale anchors
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Contingency {
    Abort = 0x01,
    Retry = 0x02,
    Escalate = 0x03,
}

/// Action outcome
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Outcome {
    Success = 0x01,
    Failure = 0x02,
    Partial = 0x03,
}

/// Revocation reason
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RevocationReason {
    Voluntary = 0x01,
    KeyCompromise = 0x02,
    PolicyChange = 0x03,
}

/// A public key with its algorithm tag
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    pub algorithm: SignatureAlgorithm,
    #[serde(with = "base64_serde")]
    pub key_data: Vec<u8>,
}

/// A signature with its algorithm tag
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub algorithm: SignatureAlgorithm,
    #[serde(with = "base64_serde")]
    pub value: Vec<u8>,
}

/// 32-byte object identifier
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectId(#[serde(with = "base64_serde_32")] pub [u8; 32]);

impl ObjectId {
    pub fn zero() -> Self {
        ObjectId([0u8; 32])
    }
}

/// 16-byte nonce
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nonce(#[serde(with = "base64_serde_16")] pub [u8; 16]);

impl Nonce {
    pub fn random() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        Nonce(bytes)
    }
}

/// Typed constraint
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Constraint {
    #[serde(rename = "max_value")]
    MaxValue {
        currency: String,
        amount: u64,
        decimals: u8,
    },
    #[serde(rename = "max_rate")]
    MaxRate {
        count: u32,
        period_seconds: u64,
    },
    #[serde(rename = "domain_allow")]
    DomainAllow { domains: Vec<String> },
    #[serde(rename = "domain_deny")]
    DomainDeny { domains: Vec<String> },
    #[serde(rename = "require_anchor_freshness")]
    RequireAnchorFreshness { max_age_seconds: u64 },
    #[serde(rename = "require_human_confirm")]
    RequireHumanConfirm { threshold: String },
    #[serde(rename = "custom")]
    Custom {
        type_uri: String,
        #[serde(with = "base64_serde")]
        value: Vec<u8>,
    },
}

/// State entry in an anchor
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEntry {
    pub source_uri: String,
    #[serde(with = "base64_serde")]
    pub state_hash: Vec<u8>,
    pub hash_alg: HashAlgorithm,
    pub label: String,
}

/// Action descriptor
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub scope_used: String,
    pub description: String,
    #[serde(with = "base64_serde")]
    pub value: Vec<u8>,
}

/// Structured value claim (Slice 7).
///
/// When a delegation carries a `MaxValue` constraint, the agent submits
/// this alongside its verify request to commit to a specific value. The
/// verifier compares the claim against the constraint; mismatched
/// currency, mismatched decimals, or claim.amount > constraint.amount
/// all fail closed.
///
/// This is signed into the receipt via the action description bytes
/// when the executor builds the receipt, giving auditors a verifiable
/// record of what the agent claimed at action time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueClaim {
    pub currency: String,
    pub amount: u64,
    pub decimals: u8,
}

/// Metadata map
pub type Metadata = std::collections::BTreeMap<String, String>;

/// Protocol errors
#[derive(Debug, Error)]
pub enum MaatError {
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid signature")]
    InvalidSignature,
    #[error("delegation expired")]
    DelegationExpired,
    #[error("delegation not yet active")]
    DelegationNotYetActive,
    #[error("scope not contained by parent")]
    ScopeNotContained,
    #[error("constraint not inherited from parent")]
    ConstraintNotInherited,
    #[error("max delegation depth exceeded")]
    MaxDepthExceeded,
    #[error("temporal bounds exceed parent")]
    TemporalBoundsExceedParent,
    #[error("principal/agent chain mismatch")]
    ChainMismatch,
    #[error("delegation revoked")]
    Revoked,
    #[error("anchor too stale")]
    AnchorTooStale,
    #[error("anchor freshness exceeds constraint")]
    AnchorFreshnessExceedsConstraint,
    #[error("anchor agent does not match delegation")]
    AnchorAgentMismatch,
    #[error("anchor delegation not found")]
    AnchorDelegationNotFound,
    #[error("action scope not contained by delegation")]
    ActionScopeNotContained,
    #[error("constraint violated: {0}")]
    ConstraintViolated(String),
    #[error("replay detected")]
    ReplayDetected,
    #[error("missing delegation chain")]
    MissingDelegationChain,
    #[error("executor signed by agent (self-attestation)")]
    SelfAttestation,
    #[error("invalid scope atom: {0}")]
    InvalidScopeAtom(String),
    #[error("anchor created_at is in the future")]
    AnchorInFuture,
    #[error("system clock error: {0}")]
    SystemClock(String),
    #[error("revocation principal does not match delegation")]
    RevocationPrincipalMismatch,
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, MaatError>;

// Helper module for base64 serde on Vec<u8>
pub mod base64_serde {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(&s)
            .map_err(serde::de::Error::custom)
    }
}

// Helper for base64 serde on [u8; 32]
pub mod base64_serde_32 {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = URL_SAFE_NO_PAD
            .decode(&s)
            .map_err(serde::de::Error::custom)?;
        let arr: [u8; 32] = vec
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected exactly 32 bytes"))?;
        Ok(arr)
    }
}

// Helper for base64 serde on [u8; 16]
pub mod base64_serde_16 {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 16], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = URL_SAFE_NO_PAD
            .decode(&s)
            .map_err(serde::de::Error::custom)?;
        let arr: [u8; 16] = vec
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected exactly 16 bytes"))?;
        Ok(arr)
    }
}

// Helper for base64 serde on [u8; 32] via ObjectId
impl ObjectId {
    pub fn to_base64(&self) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl std::fmt::Display for ObjectId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_base64())
    }
}

/// Get current unix timestamp.
/// Returns an error if the system clock is before the Unix epoch.
pub fn now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| MaatError::SystemClock(e.to_string()))
}
