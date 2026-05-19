use ed25519_dalek::{Signer as DalekSigner, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::types::*;

/// Formally abstracts a signing identity in MAAT. Can be implemented
/// by in-memory keypairs, hardware tokens (YubiKey), or cloud KMS APIs.
pub trait Signer {
    /// Returns the public key corresponding to the signing key.
    fn public_key(&self) -> PublicKey;

    /// Signs the given bytes and returns the MAAT signature struct.
    /// May fail if communicating with an external KMS/HSM.
    fn sign(&self, message: &[u8]) -> Result<Signature>;
}

/// A keypair for signing MAAT objects
#[derive(Debug)]
pub struct Keypair {
    signing_key: SigningKey,
    pub public_key: PublicKey,
}

impl Keypair {
    /// Generate a new random Ed25519 keypair
    pub fn generate() -> Self {
        let mut rng = rand::thread_rng();
        let signing_key = SigningKey::generate(&mut rng);
        let verifying_key = signing_key.verifying_key();
        Keypair {
            signing_key,
            public_key: PublicKey {
                algorithm: SignatureAlgorithm::Ed25519,
                key_data: verifying_key.to_bytes().to_vec(),
            },
        }
    }

    /// Create a keypair from a 32-byte seed (deterministic).
    /// Used for test vector generation where reproducibility is required.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Keypair {
            signing_key,
            public_key: PublicKey {
                algorithm: SignatureAlgorithm::Ed25519,
                key_data: verifying_key.to_bytes().to_vec(),
            },
        }
    }

    /// Return the 32-byte secret seed.
    ///
    /// Used by long-lived agents to persist their identity across
    /// restarts. Caller is responsible for protecting the seed at rest.
    pub fn secret_seed(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

}

impl Signer for Keypair {
    fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature> {
        let sig = DalekSigner::sign(&self.signing_key, message);
        Ok(Signature {
            algorithm: SignatureAlgorithm::Ed25519,
            value: sig.to_bytes().to_vec(),
        })
    }
}

/// Verify a signature against a public key and message
pub fn verify_signature(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    match (public_key.algorithm, signature.algorithm) {
        (SignatureAlgorithm::Ed25519, SignatureAlgorithm::Ed25519) => {
            let vk_bytes: [u8; 32] = public_key
                .key_data
                .as_slice()
                .try_into()
                .map_err(|_| MaatError::Crypto("invalid public key length".into()))?;
            let verifying_key = VerifyingKey::from_bytes(&vk_bytes)
                .map_err(|e| MaatError::Crypto(e.to_string()))?;

            let sig_bytes: [u8; 64] = signature
                .value
                .as_slice()
                .try_into()
                .map_err(|_| MaatError::Crypto("invalid signature length".into()))?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

            verifying_key
                .verify(message, &sig)
                .map_err(|_| MaatError::InvalidSignature)
        }
        _ => Err(MaatError::Crypto("unsupported algorithm".into())),
    }
}

/// Compute SHA-256 hash
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Compute ObjectId from canonical bytes
pub fn object_id(canonical_bytes: &[u8]) -> ObjectId {
    ObjectId(sha256(canonical_bytes))
}
