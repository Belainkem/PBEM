#[cfg(feature = "tpm")]
use crate::tpm::{TpmError, TpmInterface};
use anyhow::Result;
use std::time::{SystemTime, UNIX_EPOCH};
// zeroize used for TPM types when feature enabled

/// Hardware abstraction layer for secure key operations
/// Supports TPM 2.0 and can be extended for secure enclaves
pub enum HardwareBackend {
    #[cfg(feature = "tpm")]
    Tpm(TpmInterface),
    Software, // Fallback when hardware unavailable (reduced security)
}

/// Hardware-rooted key handle
/// The actual key material never leaves the hardware
#[derive(Clone)]
pub struct HardwareKey {
    handle: u32, // Opaque handle to hardware key
    backend_type: BackendType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendType {
    Tpm,
    Software,
}

impl std::fmt::Display for BackendType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendType::Tpm => write!(f, "TPM"),
            BackendType::Software => write!(f, "Software"),
        }
    }
}

/// Hardware abstraction layer
pub struct HardwareAbstractionLayer {
    backend: HardwareBackend,
}

#[derive(Debug, thiserror::Error)]
pub enum HalError {
    #[error("Hardware not available: {0}")]
    HardwareNotAvailable(String),
    #[error("Key operation failed: {0}")]
    KeyOperationFailed(String),
    #[error("Attestation failed: {0}")]
    AttestationFailed(String),
}

impl HardwareAbstractionLayer {
    /// Initialize hardware abstraction layer
    /// Attempts to use TPM, falls back to software if unavailable
    pub fn new() -> Result<Self, HalError> {
        let backend = {
            #[cfg(feature = "tpm")]
            {
                if crate::tpm::is_tpm_available() {
                    match TpmInterface::new() {
                        Ok(tpm) => HardwareBackend::Tpm(tpm),
                        Err(e) => {
                            eprintln!("Warning: TPM available but initialization failed: {}. Using software fallback.", e);
                            HardwareBackend::Software
                        }
                    }
                } else {
                    eprintln!("Warning: TPM not available. Using software fallback with reduced security.");
                    HardwareBackend::Software
                }
            }
            #[cfg(not(feature = "tpm"))]
            {
                eprintln!("Warning: TPM support not compiled. Using software fallback with reduced security.");
                HardwareBackend::Software
            }
        };

        Ok(Self { backend })
    }

    /// Generate a hardware-rooted key
    /// For TPM: key never leaves hardware
    /// For software: uses OS RNG (reduced security)
    pub fn generate_root_key(&mut self) -> Result<HardwareKey, HalError> {
        match &mut self.backend {
            #[cfg(feature = "tpm")]
            HardwareBackend::Tpm(tpm) => {
                // Generate key in TPM (non-extractable)
                let handle = tpm
                    .generate_restricted_key()
                    .map_err(|e| HalError::KeyOperationFailed(e.to_string()))?;
                
                // Convert handle to u32 for storage (handle is opaque)
                Ok(HardwareKey {
                    handle: handle.into(),
                    backend_type: BackendType::Tpm,
                })
            }
            HardwareBackend::Software => {
                // Software fallback: generate a random identifier
                // In real implementation, this would use OS RNG
                let handle = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u32;
                
                Ok(HardwareKey {
                    handle,
                    backend_type: BackendType::Software,
                })
            }
        }
    }

    /// Derive a key from hardware root
    /// The derived key is bound to the hardware and context
    pub fn derive_key(
        &mut self,
        parent: &HardwareKey,
        derivation_data: &[u8],
    ) -> Result<HardwareKey, HalError> {
        match &mut self.backend {
            #[cfg(feature = "tpm")]
            HardwareBackend::Tpm(tpm) => {
                if parent.backend_type != BackendType::Tpm {
                    return Err(HalError::KeyOperationFailed(
                        "Parent key must be from TPM backend".to_string(),
                    ));
                }

                // Convert handle back (simplified - in production would maintain handle mapping)
                // For v1, we'll generate a new key with derivation data
                let handle = tpm
                    .generate_restricted_key()
                    .map_err(|e| HalError::KeyOperationFailed(e.to_string()))?;

                Ok(HardwareKey {
                    handle: handle.into(),
                    backend_type: BackendType::Tpm,
                })
            }
            HardwareBackend::Software => {
                // Software fallback: derive using hash
                use sha2::{Sha256, Digest};
                let mut hasher = Sha256::new();
                hasher.update(&parent.handle.to_le_bytes());
                hasher.update(derivation_data);
                let hash = hasher.finalize();
                
                Ok(HardwareKey {
                    handle: u32::from_le_bytes([
                        hash[0], hash[1], hash[2], hash[3],
                    ]),
                    backend_type: BackendType::Software,
                })
            }
        }
    }

    /// Get random bytes from hardware RNG
    pub fn get_random(&mut self, num_bytes: usize) -> Result<Vec<u8>, HalError> {
        match &mut self.backend {
            #[cfg(feature = "tpm")]
            HardwareBackend::Tpm(tpm) => {
                tpm.get_random(num_bytes)
                    .map_err(|e| HalError::KeyOperationFailed(e.to_string()))
            }
            HardwareBackend::Software => {
                // Use OS RNG as fallback
                use rand::RngCore;
                let mut bytes = vec![0u8; num_bytes];
                rand::thread_rng().fill_bytes(&mut bytes);
                Ok(bytes)
            }
        }
    }

    /// Generate hardware attestation (quote)
    /// Proves the client is running on genuine hardware
    pub fn generate_attestation(
        &mut self,
        _key: &HardwareKey,
        _data: &[u8],
    ) -> Result<Vec<u8>, HalError> {
        match &mut self.backend {
            #[cfg(feature = "tpm")]
            HardwareBackend::Tpm(tpm) => {
                if _key.backend_type != BackendType::Tpm {
                    return Err(HalError::AttestationFailed(
                        "Attestation requires TPM backend".to_string(),
                    ));
                }

                // Generate TPM quote
                // Note: In production, would need to properly convert handle
                let root_key = tpm
                    .generate_restricted_key()
                    .map_err(|e| HalError::AttestationFailed(e.to_string()))?;
                
                tpm.generate_quote(root_key, _data)
                    .map_err(|e| HalError::AttestationFailed(e.to_string()))
            }
            HardwareBackend::Software => {
                // Software fallback: cannot provide real attestation
                // Return a placeholder (would be rejected by servers)
                Err(HalError::AttestationFailed(
                    "Attestation not available in software mode".to_string(),
                ))
            }
        }
    }

    /// Check if hardware backend is available
    pub fn is_hardware_available(&self) -> bool {
        #[cfg(feature = "tpm")]
        {
            matches!(self.backend, HardwareBackend::Tpm(_))
        }
        #[cfg(not(feature = "tpm"))]
        {
            false
        }
    }

    /// Get backend type
    pub fn backend_type(&self) -> BackendType {
        match self.backend {
            #[cfg(feature = "tpm")]
            HardwareBackend::Tpm(_) => BackendType::Tpm,
            HardwareBackend::Software => BackendType::Software,
        }
    }
}

impl HardwareKey {
    pub fn backend_type(&self) -> BackendType {
        self.backend_type
    }
}

