use crate::encryption::EncryptionContext;
use crate::key_derivation::MessageKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A proof witness (private inputs to proof generation)
/// Witnesses are context-bound and cannot be reused
pub trait Witness: Send + Sync {
    /// Get witness version
    fn version(&self) -> u8;

    /// Validate witness format
    fn validate(&self) -> Result<(), WitnessError>;

    /// Get witness type
    fn witness_type(&self) -> WitnessType;

    /// Bind witness to statement context
    /// Returns error if witness cannot be used with this context
    fn bind_to_context(&self, context: &crate::zkp::statement::StatementContext) -> Result<(), WitnessError>;
}

/// Witness type identifier
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitnessType {
    /// Encryption witness
    Encryption,
    /// Key usage witness
    KeyUsage,
    /// Ratchet witness
    Ratchet,
    /// Deletion witness
    Deletion,
}

/// Encryption witness (private inputs for encryption proof)
#[derive(ZeroizeOnDrop)]
pub struct EncryptionWitness {
    /// Message key (private)
    pub key: MessageKey,
    /// Plaintext (private)
    pub plaintext: Vec<u8>,
    /// Encryption context
    pub context: EncryptionContext,
    /// Bound context (prevents reuse)
    bound_context: Option<crate::zkp::statement::StatementContext>,
}

impl EncryptionWitness {
    /// Create a new encryption witness
    pub fn new(
        key: MessageKey,
        plaintext: Vec<u8>,
        context: EncryptionContext,
    ) -> Self {
        Self {
            key,
            plaintext,
            context,
            bound_context: None,
        }
    }

    /// Bind witness to statement context (prevents cross-context reuse)
    pub fn bind(&mut self, context: crate::zkp::statement::StatementContext) -> Result<(), WitnessError> {
        if self.bound_context.is_some() {
            return Err(WitnessError::AlreadyBound);
        }
        self.bound_context = Some(context);
        Ok(())
    }

    /// Check if witness is bound
    pub fn is_bound(&self) -> bool {
        self.bound_context.is_some()
    }

    /// Get bound context (if any)
    pub fn bound_context(&self) -> Option<&crate::zkp::statement::StatementContext> {
        self.bound_context.as_ref()
    }
}

impl Witness for EncryptionWitness {
    fn version(&self) -> u8 {
        1
    }

    fn validate(&self) -> Result<(), WitnessError> {
        // Validate key material is not zero
        if self.key.key_material().iter().all(|&b| b == 0) {
            return Err(WitnessError::InvalidFormat("Key material is zero".to_string()));
        }

        // Validate plaintext is not empty (or handle empty case appropriately)
        // For now, allow empty plaintext

        Ok(())
    }

    fn witness_type(&self) -> WitnessType {
        WitnessType::Encryption
    }

    fn bind_to_context(&self, context: &crate::zkp::statement::StatementContext) -> Result<(), WitnessError> {
        // Check if witness is already bound to a different context
        if let Some(ref bound) = self.bound_context {
            if bound.serialize() != context.serialize() {
                return Err(WitnessError::ContextMismatch);
            }
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("Invalid witness format: {0}")]
    InvalidFormat(String),
    #[error("Witness already bound to context")]
    AlreadyBound,
    #[error("Witness context mismatch")]
    ContextMismatch,
    #[error("Witness not bound to context")]
    NotBound,
}

