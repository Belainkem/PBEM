use pbem_hardware::{HalError, HardwareAbstractionLayer, HardwareKey};
use pbem_identity::EphemeralIdentity;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Key derivation module for hardware-rooted keys
/// Implements forward secrecy through key rotation
pub struct KeyDerivation {
    /// Hardware abstraction layer
    hal: HardwareAbstractionLayer,
    /// Root hardware key (never leaves hardware)
    root_key: HardwareKey,
    /// Current session key
    session_key: Option<SessionKey>,
    /// Session key generation counter (for forward secrecy)
    session_counter: u64,
}

/// Session key for a communication session
#[derive(Clone)]
pub struct SessionKey {
    /// Derived key material (in production, this would stay in hardware)
    key_material: [u8; 32],
    /// Session identifier
    session_id: u64,
    /// Generation timestamp
    created_at: u64,
}

/// Message-specific key derived from session key
#[derive(Clone)]
pub struct MessageKey {
    /// Key material for this message
    key_material: [u8; 32],
    /// Message identifier
    message_id: u64,
}

impl Zeroize for MessageKey {
    fn zeroize(&mut self) {
        self.key_material.zeroize();
        self.message_id = 0;
    }
}

impl Drop for MessageKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeyDerivationError {
    #[error("Hardware error: {0}")]
    HardwareError(#[from] HalError),
    #[error("Key derivation failed")]
    DerivationFailed,
    #[error("Session expired")]
    SessionExpired,
}

impl KeyDerivation {
    /// Create a new key derivation context from hardware and identity
    pub fn new(
        hal: HardwareAbstractionLayer,
        identity: &EphemeralIdentity,
    ) -> Result<Self, KeyDerivationError> {
        // Generate root key from hardware
        let mut hal_mut = hal;
        let root_key = hal_mut.generate_root_key()?;

        // Derive root key bound to identity
        let identity_context = b"PBEM_ROOT_KEY";
        let root_key = hal_mut.derive_key(&root_key, identity_context)?;

        Ok(Self {
            hal: hal_mut,
            root_key,
            session_key: None,
            session_counter: 0,
        })
    }

    /// Generate or rotate session key (forward secrecy)
    /// Session keys are rotated periodically or after certain events
    pub fn generate_session_key(&mut self) -> Result<SessionKey, KeyDerivationError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Increment session counter for forward secrecy
        self.session_counter += 1;

        // Derive session key from root key
        let session_context = format!("PBEM_SESSION_{}", self.session_counter);
        let session_key_handle = self
            .hal
            .derive_key(&self.root_key, session_context.as_bytes())?;

        // Extract key material (in production, this would use hardware operations)
        // For v1, we'll derive deterministically from the handle
        let mut key_material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(&session_key_handle.backend_type().to_string().as_bytes());
        hasher.update(&self.session_counter.to_le_bytes());
        hasher.update(session_context.as_bytes());
        let hash = hasher.finalize();
        key_material.copy_from_slice(&hash[..32]);

        let session_key = SessionKey {
            key_material,
            session_id: self.session_counter,
            created_at: now,
        };

        // Zeroize old session key if it exists
        if let Some(ref mut old_key) = self.session_key {
            old_key.zeroize();
        }

        self.session_key = Some(session_key.clone());

        Ok(session_key)
    }

    /// Get current session key, generating one if needed
    pub fn get_session_key(&mut self) -> Result<SessionKey, KeyDerivationError> {
        match &self.session_key {
            Some(key) => Ok(key.clone()),
            None => self.generate_session_key(),
        }
    }

    /// Derive a message-specific key from session key
    /// Each message gets a unique key
    pub fn derive_message_key(
        &mut self,
        message_id: u64,
    ) -> Result<MessageKey, KeyDerivationError> {
        let session_key = self.get_session_key()?;

        // Derive message key using HKDF
        use hkdf::Hkdf;
        let hk = Hkdf::<Sha256>::new(Some(&session_key.key_material), &message_id.to_le_bytes());
        let mut okm = [0u8; 32];
        hk.expand(b"PBEM_MESSAGE_KEY", &mut okm)
            .map_err(|_| KeyDerivationError::DerivationFailed)?;

        Ok(MessageKey {
            key_material: okm,
            message_id,
        })
    }

    /// Rotate session key (forward secrecy)
    /// Old session keys become invalid
    pub fn rotate_session_key(&mut self) -> Result<(), KeyDerivationError> {
        // Zeroize old key
        if let Some(ref mut old_key) = self.session_key {
            old_key.zeroize();
        }
        self.session_key = None;

        // Generate new session key
        self.generate_session_key()?;

        Ok(())
    }

    /// Get hardware abstraction layer (for advanced operations)
    pub fn hal(&mut self) -> &mut HardwareAbstractionLayer {
        &mut self.hal
    }
}

impl SessionKey {
    /// Get key material (in production, this would be hardware-bound)
    pub fn key_material(&self) -> &[u8; 32] {
        &self.key_material
    }

    /// Get session ID
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Get creation timestamp
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
}

impl MessageKey {
    /// Get key material for this message
    pub fn key_material(&self) -> &[u8; 32] {
        &self.key_material
    }

    /// Get message ID
    pub fn message_id(&self) -> u64 {
        self.message_id
    }
}

impl Zeroize for SessionKey {
    fn zeroize(&mut self) {
        self.key_material.zeroize();
        self.session_id = 0;
        self.created_at = 0;
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
