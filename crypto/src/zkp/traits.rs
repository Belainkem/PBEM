use crate::encryption::{EncryptedMessage, EncryptionContext};
use crate::key_derivation::MessageKey;

/// Zero-knowledge proof that encryption was performed correctly
/// Proves: correct encryption logic, correct keys used, no plaintext leakage
#[derive(Clone)]
pub struct EncryptionProof {
    /// Proof data (format depends on ZKP system)
    proof_data: Vec<u8>,
    /// Public inputs to the proof
    public_inputs: Vec<u8>,
}

/// Statement being proven (what the proof attests to)
pub struct EncryptionStatement {
    /// Encrypted message
    pub encrypted: EncryptedMessage,
    /// Message key identifier (not the key itself)
    pub key_id: Vec<u8>,
    /// Encryption context metadata
    pub context_metadata: Vec<u8>,
}

/// Witness data (private inputs to proof generation)
pub struct EncryptionWitness {
    /// Message key (private)
    pub key: MessageKey,
    /// Plaintext (private)
    pub plaintext: Vec<u8>,
    /// Encryption context
    pub context: EncryptionContext,
}

/// Trait for zero-knowledge proof systems
/// Allows plugging in different ZKP implementations (SNARKs, STARKs, Bulletproofs)
pub trait ZkpSystem: Send + Sync {
    /// Generate a proof that encryption was performed correctly
    /// 
    /// Proves:
    /// - Correct encryption algorithm was used
    /// - Correct key was used (without revealing the key)
    /// - No plaintext leakage occurred
    /// - Message size is within bounds
    fn prove_encryption(
        &self,
        statement: &EncryptionStatement,
        witness: &EncryptionWitness,
    ) -> Result<EncryptionProof, ZkpError>;

    /// Verify a proof of correct encryption
    /// Returns true if proof is valid
    fn verify_encryption(
        &self,
        statement: &EncryptionStatement,
        proof: &EncryptionProof,
    ) -> Result<bool, ZkpError>;

    /// Generate a proof that correct keys were used
    /// (without revealing the keys)
    fn prove_key_usage(
        &self,
        key_id: &[u8],
        witness: &EncryptionWitness,
    ) -> Result<EncryptionProof, ZkpError>;

    /// Verify proof of correct key usage
    fn verify_key_usage(
        &self,
        key_id: &[u8],
        proof: &EncryptionProof,
    ) -> Result<bool, ZkpError>;

    /// Get the name/identifier of this ZKP system
    fn system_name(&self) -> &str;
}

#[derive(Debug, thiserror::Error)]
pub enum ZkpError {
    #[error("Proof generation failed: {0}")]
    ProofGenerationFailed(String),
    #[error("Proof verification failed: {0}")]
    ProofVerificationFailed(String),
    #[error("Invalid statement: {0}")]
    InvalidStatement(String),
    #[error("Invalid witness: {0}")]
    InvalidWitness(String),
}

impl EncryptionProof {
    /// Create a new proof
    pub fn new(proof_data: Vec<u8>, public_inputs: Vec<u8>) -> Self {
        Self {
            proof_data,
            public_inputs,
        }
    }

    /// Get proof data
    pub fn proof_data(&self) -> &[u8] {
        &self.proof_data
    }

    /// Get public inputs
    pub fn public_inputs(&self) -> &[u8] {
        &self.public_inputs
    }

    /// Serialize proof
    pub fn to_bytes(&self) -> Vec<u8> {
        use bincode::serialize;
        serialize(self).unwrap_or_default()
    }

    /// Deserialize proof
    pub fn from_bytes(data: &[u8]) -> Result<Self, ZkpError> {
        use bincode::deserialize;
        deserialize(data).map_err(|e| ZkpError::ProofVerificationFailed(e.to_string()))
    }
}

