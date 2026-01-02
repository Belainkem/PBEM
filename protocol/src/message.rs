use pbem_crypto::encryption::EncryptedMessage;
use pbem_crypto::zkp::EncryptionProof;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Constant message size (matches encryption module)
pub const PROTOCOL_MESSAGE_SIZE: usize = 4096;

/// Message in the PBEM protocol
/// Constant-size structure with encrypted payload and consensus metadata
#[derive(Clone, Serialize, Deserialize)]
pub struct ProtocolMessage {
    /// Encrypted message payload
    encrypted_payload: EncryptedMessage,
    /// Zero-knowledge proof of correct encryption
    encryption_proof: EncryptionProof,
    /// Consensus metadata (for validation, not storage)
    consensus_metadata: ConsensusMetadata,
    /// Message identifier (hash-based, not sequential)
    message_id: [u8; 32],
    /// Padding to ensure constant size
    padding: Vec<u8>,
}

/// Consensus metadata for message validation
/// Does not contain sender/receiver identifiers in plaintext
#[derive(Clone, Serialize, Deserialize)]
pub struct ConsensusMetadata {
    /// Epoch number (for forward secrecy)
    epoch: u64,
    /// Consensus round identifier
    round_id: u64,
    /// Message hash (for existence validation)
    message_hash: [u8; 32],
    /// Timestamp (obfuscated to prevent correlation)
    obfuscated_timestamp: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("Invalid message size")]
    InvalidSize,
    #[error("Serialization failed: {0}")]
    SerializationFailed(String),
    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),
}

impl ProtocolMessage {
    /// Create a new protocol message
    pub fn new(
        encrypted_payload: EncryptedMessage,
        encryption_proof: EncryptionProof,
        epoch: u64,
        round_id: u64,
    ) -> Self {
        // Compute message hash
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&encrypted_payload.to_bytes());
        hasher.update(&encryption_proof.to_bytes());
        let message_hash = hasher.finalize();
        let mut message_id = [0u8; 32];
        message_id.copy_from_slice(&message_hash);

        // Obfuscate timestamp (add random offset to prevent correlation)
        let base_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let obfuscated_timestamp = base_time.wrapping_add(
            u64::from_le_bytes(message_hash[0..8].try_into().unwrap_or([0; 8])),
        );

        let consensus_metadata = ConsensusMetadata {
            epoch,
            round_id,
            message_hash: message_hash.into(),
            obfuscated_timestamp,
        };

        // Calculate padding needed to reach constant size
        let metadata_size = bincode::serialize(&consensus_metadata)
            .map(|v| v.len())
            .unwrap_or(0);
        let proof_size = encryption_proof.to_bytes().len();
        let payload_size = encrypted_payload.size();
        let base_size = metadata_size + proof_size + payload_size + 32; // +32 for message_id

        let padding_size = if base_size < PROTOCOL_MESSAGE_SIZE {
            PROTOCOL_MESSAGE_SIZE - base_size
        } else {
            0
        };

        let mut padding = vec![0u8; padding_size];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut padding);

        Self {
            encrypted_payload,
            encryption_proof,
            consensus_metadata,
            message_id,
            padding,
        }
    }

    /// Get message ID
    pub fn message_id(&self) -> &[u8; 32] {
        &self.message_id
    }

    /// Get encrypted payload
    pub fn encrypted_payload(&self) -> &EncryptedMessage {
        &self.encrypted_payload
    }

    /// Get encryption proof
    pub fn encryption_proof(&self) -> &EncryptionProof {
        &self.encryption_proof
    }

    /// Get consensus metadata
    pub fn consensus_metadata(&self) -> &ConsensusMetadata {
        &self.consensus_metadata
    }

    /// Serialize message to bytes (constant size)
    pub fn to_bytes(&self) -> Result<Vec<u8>, MessageError> {
        let serialized = bincode::serialize(self)
            .map_err(|e| MessageError::SerializationFailed(e.to_string()))?;

        // Ensure constant size
        if serialized.len() > PROTOCOL_MESSAGE_SIZE {
            return Err(MessageError::InvalidSize);
        }

        // Pad to exact size if needed
        let mut result = serialized;
        if result.len() < PROTOCOL_MESSAGE_SIZE {
            result.resize(PROTOCOL_MESSAGE_SIZE, 0);
        }

        Ok(result)
    }

    /// Deserialize message from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, MessageError> {
        if data.len() != PROTOCOL_MESSAGE_SIZE {
            return Err(MessageError::InvalidSize);
        }

        // Try to deserialize (may have padding)
        // Find actual message boundary by trying to deserialize progressively
        for end in (0..=data.len()).rev() {
            if let Ok(msg) = bincode::deserialize::<ProtocolMessage>(&data[..end]) {
                return Ok(msg);
            }
        }

        Err(MessageError::DeserializationFailed(
            "Could not deserialize message".to_string(),
        ))
    }

    /// Verify message format and size
    pub fn verify_format(&self) -> bool {
        // Check that message can be serialized to correct size
        self.to_bytes()
            .map(|bytes| bytes.len() == PROTOCOL_MESSAGE_SIZE)
            .unwrap_or(false)
    }
}

impl ConsensusMetadata {
    /// Get epoch
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Get round ID
    pub fn round_id(&self) -> u64 {
        self.round_id
    }

    /// Get message hash
    pub fn message_hash(&self) -> &[u8; 32] {
        &self.message_hash
    }

    /// Get obfuscated timestamp
    pub fn obfuscated_timestamp(&self) -> u64 {
        self.obfuscated_timestamp
    }
}

impl Zeroize for ProtocolMessage {
    fn zeroize(&mut self) {
        self.padding.zeroize();
        // Note: encrypted_payload and encryption_proof are already encrypted/obfuscated
        // but we zeroize metadata
        self.consensus_metadata.message_hash.zeroize();
    }
}

impl Drop for ProtocolMessage {
    fn drop(&mut self) {
        self.zeroize();
    }
}

