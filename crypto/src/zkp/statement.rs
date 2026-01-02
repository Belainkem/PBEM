use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Statement version for future compatibility
pub const STATEMENT_VERSION: u8 = 1;

/// A proof statement (what is being proven)
/// Statements are deterministic: same inputs → same statement
pub trait Statement: Send + Sync {
    /// Get statement version
    fn version(&self) -> u8;

    /// Serialize statement deterministically
    fn serialize(&self) -> Result<Vec<u8>, StatementError>;

    /// Validate statement format
    fn validate(&self) -> Result<(), StatementError>;

    /// Get statement type identifier
    fn statement_type(&self) -> StatementType;

    /// Get statement context (session, identity, epoch, etc.)
    fn context(&self) -> StatementContext;
}

/// Statement type identifier
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatementType {
    /// Encryption correctness proof
    Encryption,
    /// Key usage proof
    KeyUsage,
    /// Forward secrecy (ratchet) proof
    Ratchet,
    /// Cryptographic deletion proof
    Deletion,
}

/// Statement context (binds proof to specific context)
#[derive(Clone, Serialize, Deserialize)]
pub struct StatementContext {
    /// Session identifier
    pub session_id: u64,
    /// Identity identifier (public)
    pub identity_id: [u8; 32],
    /// Epoch number
    pub epoch: u64,
    /// Message identifier (if applicable)
    pub message_id: Option<[u8; 32]>,
    /// Additional context data
    pub additional: Vec<u8>,
}

impl StatementContext {
    /// Create a new statement context
    pub fn new(
        session_id: u64,
        identity_id: [u8; 32],
        epoch: u64,
        message_id: Option<[u8; 32]>,
    ) -> Self {
        Self {
            session_id,
            identity_id,
            epoch,
            message_id,
            additional: Vec::new(),
        }
    }

    /// Serialize context deterministically
    pub fn serialize(&self) -> Vec<u8> {
        use bincode::serialize;
        serialize(self).unwrap_or_default()
    }

    /// Create context hash for binding
    pub fn hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&self.serialize());
        let hash = hasher.finalize();
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StatementError {
    #[error("Invalid statement format: {0}")]
    InvalidFormat(String),
    #[error("Serialization failed: {0}")]
    SerializationFailed(String),
    #[error("Invalid version: {0}")]
    InvalidVersion(u8),
    #[error("Missing required field: {0}")]
    MissingField(String),
}

impl Zeroize for StatementContext {
    fn zeroize(&mut self) {
        self.identity_id.zeroize();
        if let Some(ref mut msg_id) = self.message_id {
            msg_id.zeroize();
        }
        self.additional.zeroize();
    }
}

