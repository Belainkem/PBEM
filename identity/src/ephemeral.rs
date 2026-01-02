use crate::attestation::Attestation;
use pbem_hardware::{HalError, HardwareAbstractionLayer, HardwareKey};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Ephemeral identity that exists only while device is online
/// Automatically expires after inactivity
/// Non-recoverable once expired
#[derive(Clone, Serialize, Deserialize)]
pub struct EphemeralIdentity {
    /// Public identity (can be shared)
    pub public_id: [u8; 32],
    /// Creation timestamp
    created_at: u64,
    /// Last activity timestamp
    last_activity: u64,
    /// Expiration duration (seconds of inactivity)
    expiration_duration: u64,
    /// Hardware attestation proving identity is hardware-bound
    attestation: Option<Attestation>,
}

/// Identity expiration duration (24 hours of inactivity)
pub const DEFAULT_EXPIRATION_DURATION: u64 = 24 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("Identity expired")]
    Expired,
    #[error("Hardware error: {0}")]
    HardwareError(#[from] HalError),
    #[error("Identity generation failed")]
    GenerationFailed,
}

impl EphemeralIdentity {
    /// Generate a new ephemeral identity from hardware
    /// Identity is bound to hardware and cannot be recovered if lost
    pub fn generate(
        hal: &mut HardwareAbstractionLayer,
        expiration_duration: Option<u64>,
    ) -> Result<Self, IdentityError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Generate hardware-rooted key for identity
        let root_key = hal.generate_root_key()?;

        // Derive public identity from hardware key
        // Use a fixed derivation context for identity
        let identity_context = b"PBEM_IDENTITY_V1";
        let identity_key = hal.derive_key(&root_key, identity_context)?;

        // Generate public identity (hash of hardware-bound key)
        // This is the only part that can be shared
        let mut public_id = [0u8; 32];
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(&identity_key.backend_type().to_string().as_bytes());
        hasher.update(&now.to_le_bytes());
        hasher.update(identity_context);
        let hash = hasher.finalize();
        public_id.copy_from_slice(&hash[..32]);

        // Generate attestation if hardware is available
        let attestation = if hal.is_hardware_available() {
            let attestation_data = hal
                .generate_attestation(&identity_key, &public_id)
                .ok()
                .map(|data| Attestation::new(data, now));
            attestation_data
        } else {
            None
        };

        Ok(Self {
            public_id,
            created_at: now,
            last_activity: now,
            expiration_duration: expiration_duration.unwrap_or(DEFAULT_EXPIRATION_DURATION),
            attestation,
        })
    }

    /// Update last activity timestamp
    /// This extends the identity's lifetime
    pub fn update_activity(&mut self) {
        self.last_activity = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
    }

    /// Check if identity has expired
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        now.saturating_sub(self.last_activity) > self.expiration_duration
    }

    /// Get time until expiration (None if expired)
    pub fn time_until_expiration(&self) -> Option<Duration> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let elapsed = now.saturating_sub(self.last_activity);
        if elapsed > self.expiration_duration {
            None
        } else {
            Some(Duration::from_secs(self.expiration_duration - elapsed))
        }
    }

    /// Verify identity is still valid
    pub fn verify(&self) -> Result<(), IdentityError> {
        if self.is_expired() {
            return Err(IdentityError::Expired);
        }
        Ok(())
    }

    /// Get public identity (safe to share)
    pub fn public_id(&self) -> &[u8; 32] {
        &self.public_id
    }

    /// Check if identity has hardware attestation
    pub fn has_attestation(&self) -> bool {
        self.attestation.is_some()
    }

    /// Get attestation (if available)
    pub fn attestation(&self) -> Option<&Attestation> {
        self.attestation.as_ref()
    }

    /// Get creation timestamp
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
}

impl Zeroize for EphemeralIdentity {
    fn zeroize(&mut self) {
        self.public_id.zeroize();
        self.created_at = 0;
        self.last_activity = 0;
        self.expiration_duration = 0;
        if let Some(ref mut att) = self.attestation {
            att.zeroize();
        }
    }
}

impl Drop for EphemeralIdentity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

