use crate::key_derivation::MessageKey;
use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use pqcrypto_kyber::kyber1024::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Constant message size (4KB) to prevent size-based correlation
pub const MESSAGE_SIZE: usize = 4096;

/// Encryption context for a single message
/// Ephemeral - destroyed after use
pub struct EncryptionContext {
    /// Message key
    key: MessageKey,
    /// Nonce for this encryption
    nonce: [u8; 12],
}

/// Encrypted message with hybrid post-quantum encryption
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct EncryptedMessage {
    /// Post-quantum KEM ciphertext (Kyber)
    kem_ciphertext: Vec<u8>,
    /// Classical symmetric ciphertext (AES-GCM)
    symmetric_ciphertext: Vec<u8>,
    /// Nonce used for encryption
    nonce: [u8; 12],
}

#[derive(Debug, thiserror::Error)]
pub enum EncryptionError {
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("Invalid message size")]
    InvalidMessageSize,
    #[error("Key derivation failed")]
    KeyDerivationFailed,
}

impl EncryptionContext {
    /// Create a new encryption context for a message
    pub fn new(key: MessageKey) -> Self {
        // Generate random nonce
        let nonce_bytes = Aes256Gcm::generate_nonce(&mut OsRng);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_bytes);

        Self { key, nonce }
    }

    /// Encrypt a message with hybrid post-quantum encryption
    /// Returns constant-size encrypted message
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncryptedMessage, EncryptionError> {
        // Pad plaintext to constant size
        let padded = self.pad_message(plaintext)?;

        // Generate post-quantum key pair for this message
        let (kem_pk, kem_sk) = kem_keypair();

        // Encapsulate shared secret using post-quantum KEM
        let (kem_ct, kem_ss) = encapsulate(&kem_pk);

        // Derive symmetric key from KEM shared secret and message key
        let symmetric_key = self.derive_symmetric_key_pq(&kem_ss)?;

        // Encrypt padded message with AES-GCM
        let cipher = Aes256Gcm::new(&symmetric_key);
        let ciphertext = cipher
            .encrypt(&Nonce::from_slice(&self.nonce), padded.as_ref())
            .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;

        // Zeroize sensitive data
        kem_sk.zeroize();

        Ok(EncryptedMessage {
            kem_ciphertext: kem_ct.as_bytes().to_vec(),
            symmetric_ciphertext: ciphertext,
            nonce: self.nonce,
        })
    }

    /// Decrypt a message
    pub fn decrypt(
        &self,
        encrypted: &EncryptedMessage,
        kem_sk: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        // Decapsulate shared secret from KEM
        let kem_sk_obj = SecretKey::from_bytes(kem_sk)
            .map_err(|_| EncryptionError::DecryptionFailed("Invalid KEM secret key".to_string()))?;
        let kem_ss = decapsulate(
            &Ciphertext::from_bytes(&encrypted.kem_ciphertext)
                .map_err(|_| EncryptionError::DecryptionFailed("Invalid KEM ciphertext".to_string()))?,
            &kem_sk_obj,
        );

        // Derive symmetric key
        let symmetric_key = self.derive_symmetric_key_pq(&kem_ss)?;

        // Decrypt with AES-GCM
        let cipher = Aes256Gcm::new(&symmetric_key);
        let plaintext = cipher
            .decrypt(&Nonce::from_slice(&encrypted.nonce), encrypted.symmetric_ciphertext.as_ref())
            .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))?;

        // Remove padding
        self.unpad_message(&plaintext)
    }

    /// Pad message to constant size
    fn pad_message(&self, message: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        if message.len() > MESSAGE_SIZE - 32 {
            return Err(EncryptionError::InvalidMessageSize);
        }

        let mut padded = vec![0u8; MESSAGE_SIZE];
        
        // First 4 bytes: original message length
        padded[0..4].copy_from_slice(&(message.len() as u32).to_le_bytes());
        
        // Next bytes: message content
        padded[4..4 + message.len()].copy_from_slice(message);
        
        // Remaining bytes: random padding
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut padded[4 + message.len()..]);

        Ok(padded)
    }

    /// Remove padding from decrypted message
    fn unpad_message(&self, padded: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        if padded.len() != MESSAGE_SIZE {
            return Err(EncryptionError::InvalidMessageSize);
        }

        // Extract original length
        let len = u32::from_le_bytes(
            padded[0..4]
                .try_into()
                .map_err(|_| EncryptionError::DecryptionFailed("Invalid padding".to_string()))?,
        ) as usize;

        if len > MESSAGE_SIZE - 32 {
            return Err(EncryptionError::InvalidMessageSize);
        }

        // Extract message
        Ok(padded[4..4 + len].to_vec())
    }

    /// Derive symmetric key from KEM shared secret and message key
    fn derive_symmetric_key_pq(&self, kem_ss: &SharedSecret) -> Result<Key<Aes256Gcm>, EncryptionError> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let hk = Hkdf::<Sha256>::new(Some(self.key.key_material()), kem_ss.as_bytes());
        let mut okm = [0u8; 32];
        hk.expand(b"PBEM_SYMMETRIC_KEY", &mut okm)
            .map_err(|_| EncryptionError::KeyDerivationFailed)?;

        Ok(Key::<Aes256Gcm>::from_slice(&okm).clone().into())
    }

    /// Get nonce
    pub fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }
}

impl EncryptedMessage {
    /// Get total size (should be constant)
    pub fn size(&self) -> usize {
        self.kem_ciphertext.len() + self.symmetric_ciphertext.len() + self.nonce.len()
    }

    /// Serialize for transmission
    pub fn to_bytes(&self) -> Vec<u8> {
        use bincode::serialize;
        serialize(self).unwrap_or_default()
    }

    /// Deserialize from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, EncryptionError> {
        use bincode::deserialize;
        deserialize(data).map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
    }
}

impl Zeroize for EncryptionContext {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

impl Drop for EncryptionContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

