use crate::encryption::EncryptedMessage;
use crate::key_derivation::MessageKey;
use crate::zkp::backend::ProofBackend;
use crate::zkp::envelope::ProofEnvelope;
use crate::zkp::statement::{Statement, StatementContext, StatementType};
use crate::zkp::witness::Witness;

/// Zero-knowledge proof that encryption was performed correctly
/// Proves: correct encryption logic, correct keys used, no plaintext leakage
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct EncryptionProof {
    /// Proof envelope (versioned, constant-size)
    envelope: ProofEnvelope,
}

/// Statement being proven (what the proof attests to)
/// Now implements Statement trait for composability
#[derive(serde::Serialize, serde::Deserialize)]
pub struct EncryptionStatement {
    /// Encrypted message
    pub encrypted: EncryptedMessage,
    /// Message key identifier (not the key itself)
    pub key_id: Vec<u8>,
    /// Encryption context metadata
    pub context_metadata: Vec<u8>,
    /// Statement context (binds to session, identity, epoch)
    pub context: StatementContext,
}

impl EncryptionStatement {
    /// Create a new encryption statement
    pub fn new(
        encrypted: EncryptedMessage,
        key_id: Vec<u8>,
        context_metadata: Vec<u8>,
        context: StatementContext,
    ) -> Self {
        Self {
            encrypted,
            key_id,
            context_metadata,
            context,
        }
    }
}

/// Witness data (private inputs to proof generation)
/// Now implements Witness trait for composability
pub struct EncryptionWitness {
    /// Message key (private)
    pub key: MessageKey,
    /// Plaintext (private)
    pub plaintext: Vec<u8>,
    /// Encryption context
    pub context: crate::encryption::EncryptionContext,
    /// Bound context (prevents reuse)
    bound_context: Option<StatementContext>,
}

impl EncryptionWitness {
    /// Create new witness
    pub fn new(
        key: MessageKey,
        plaintext: Vec<u8>,
        context: crate::encryption::EncryptionContext,
    ) -> Self {
        Self {
            key,
            plaintext,
            context,
            bound_context: None,
        }
    }

    /// Bind witness to context
    pub fn bind(&mut self, context: StatementContext) -> Result<(), crate::zkp::witness::WitnessError> {
        if self.bound_context.is_some() {
            return Err(crate::zkp::witness::WitnessError::AlreadyBound);
        }
        self.bound_context = Some(context);
        Ok(())
    }
}

/// Trait for zero-knowledge proof systems
/// Composes Statement, Witness, and ProofBackend
/// Maintains backward compatibility with v1.1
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

    /// Get the proof backend (for advanced operations)
    fn backend(&self) -> &dyn ProofBackend;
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
    #[error("Context mismatch: {0}")]
    ContextMismatch(String),
}

impl EncryptionProof {
    /// Create a new proof from envelope
    pub fn new(envelope: ProofEnvelope) -> Self {
        Self { envelope }
    }

    /// Get proof envelope
    pub fn envelope(&self) -> &ProofEnvelope {
        &self.envelope
    }

    /// Get proof data (backward compatibility)
    pub fn proof_data(&self) -> &[u8] {
        self.envelope.proof_data()
    }

    /// Get public inputs (backward compatibility)
    pub fn public_inputs(&self) -> &[u8] {
        self.envelope.public_inputs()
    }

    /// Serialize proof (backward compatibility)
    pub fn to_bytes(&self) -> Vec<u8> {
        self.envelope.to_bytes().unwrap_or_default()
    }

    /// Deserialize proof (backward compatibility)
    pub fn from_bytes(data: &[u8]) -> Result<Self, ZkpError> {
        let envelope = ProofEnvelope::from_bytes(data)
            .map_err(|e| ZkpError::ProofVerificationFailed(e.to_string()))?;
        Ok(Self::new(envelope))
    }
}

// Implement Statement for EncryptionStatement
impl Statement for EncryptionStatement {
    fn version(&self) -> u8 {
        1
    }

    fn serialize(&self) -> Result<Vec<u8>, crate::zkp::statement::StatementError> {
        use bincode::serialize;
        serialize(self).map_err(|e| crate::zkp::statement::StatementError::SerializationFailed(e.to_string()))
    }

    fn validate(&self) -> Result<(), crate::zkp::statement::StatementError> {
        // Validate encrypted message is not empty
        if self.encrypted.to_bytes().is_empty() {
            return Err(crate::zkp::statement::StatementError::InvalidFormat(
                "Encrypted message is empty".to_string(),
            ));
        }

        // Validate key_id is not empty
        if self.key_id.is_empty() {
            return Err(crate::zkp::statement::StatementError::MissingField(
                "key_id".to_string(),
            ));
        }

        Ok(())
    }

    fn statement_type(&self) -> StatementType {
        StatementType::Encryption
    }

    fn context(&self) -> StatementContext {
        self.context.clone()
    }
}

// Implement Witness for EncryptionWitness
impl Witness for EncryptionWitness {
    fn version(&self) -> u8 {
        1
    }

    fn validate(&self) -> Result<(), crate::zkp::witness::WitnessError> {
        // Validate key material is not zero
        if self.key.key_material().iter().all(|&b| b == 0) {
            return Err(crate::zkp::witness::WitnessError::InvalidFormat(
                "Key material is zero".to_string(),
            ));
        }

        Ok(())
    }

    fn witness_type(&self) -> crate::zkp::witness::WitnessType {
        crate::zkp::witness::WitnessType::Encryption
    }

    fn bind_to_context(&self, context: &StatementContext) -> Result<(), crate::zkp::witness::WitnessError> {
        // Check if witness is already bound to a different context
        if let Some(ref bound) = self.bound_context {
            if bound.serialize() != context.serialize() {
                return Err(crate::zkp::witness::WitnessError::ContextMismatch);
            }
        }
        Ok(())
    }
}
