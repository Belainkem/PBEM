use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Constant proof envelope size (4KB to match message size)
pub const PROOF_ENVELOPE_SIZE: usize = 4096;

/// Proof envelope containing proof data with versioning and metadata
/// All proofs serialize to constant-size envelopes
#[derive(Clone, Serialize, Deserialize)]
pub struct ProofEnvelope {
    /// Proof version
    version: u8,
    /// Proof type
    proof_type: ProofType,
    /// Statement context hash (binds proof to context)
    context_hash: [u8; 32],
    /// Proof data
    proof_data: Vec<u8>,
    /// Public inputs
    public_inputs: Vec<u8>,
    /// Padding to constant size
    padding: Vec<u8>,
}

/// Proof type identifier
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofType {
    /// Encryption proof
    Encryption,
    /// Key usage proof
    KeyUsage,
    /// Ratchet proof
    Ratchet,
    /// Deletion proof
    Deletion,
}

impl ProofEnvelope {
    /// Create a new proof envelope
    pub fn new(
        version: u8,
        proof_type: ProofType,
        context_hash: [u8; 32],
        proof_data: Vec<u8>,
        public_inputs: Vec<u8>,
    ) -> Self {
        // Calculate padding needed
        let base_size = 1 + 1 + 32 + proof_data.len() + public_inputs.len();
        let padding_size = if base_size < PROOF_ENVELOPE_SIZE {
            PROOF_ENVELOPE_SIZE - base_size
        } else {
            0
        };

        let mut padding = vec![0u8; padding_size];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut padding);

        Self {
            version,
            proof_type,
            context_hash,
            proof_data,
            public_inputs,
            padding,
        }
    }

    /// Get proof version
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Get proof type
    pub fn proof_type(&self) -> ProofType {
        self.proof_type
    }

    /// Get context hash
    pub fn context_hash(&self) -> &[u8; 32] {
        &self.context_hash
    }

    /// Get proof data
    pub fn proof_data(&self) -> &[u8] {
        &self.proof_data
    }

    /// Get public inputs
    pub fn public_inputs(&self) -> &[u8] {
        &self.public_inputs
    }

    /// Serialize to constant-size bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let serialized = bincode::serialize(self)
            .map_err(|e| EnvelopeError::SerializationFailed(e.to_string()))?;

        if serialized.len() > PROOF_ENVELOPE_SIZE {
            return Err(EnvelopeError::InvalidSize);
        }

        // Pad to exact size
        let mut result = serialized;
        result.resize(PROOF_ENVELOPE_SIZE, 0);

        Ok(result)
    }

    /// Deserialize from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, EnvelopeError> {
        if data.len() != PROOF_ENVELOPE_SIZE {
            return Err(EnvelopeError::InvalidSize);
        }

        // Find actual envelope boundary
        for end in (0..=data.len()).rev() {
            if let Ok(envelope) = bincode::deserialize::<ProofEnvelope>(&data[..end]) {
                return Ok(envelope);
            }
        }

        Err(EnvelopeError::DeserializationFailed(
            "Could not deserialize proof envelope".to_string(),
        ))
    }

    /// Verify envelope format
    pub fn verify_format(&self) -> bool {
        self.to_bytes()
            .map(|bytes| bytes.len() == PROOF_ENVELOPE_SIZE)
            .unwrap_or(false)
    }

    /// Verify context binding
    pub fn verify_context(&self, context_hash: &[u8; 32]) -> bool {
        self.context_hash == *context_hash
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("Invalid envelope size")]
    InvalidSize,
    #[error("Serialization failed: {0}")]
    SerializationFailed(String),
    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),
}

impl Zeroize for ProofEnvelope {
    fn zeroize(&mut self) {
        self.context_hash.zeroize();
        self.proof_data.zeroize();
        self.public_inputs.zeroize();
        self.padding.zeroize();
    }
}

