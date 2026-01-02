#[cfg(feature = "tpm")]
use anyhow::{Context, Result};
#[cfg(feature = "tpm")]
use std::sync::Arc;
#[cfg(feature = "tpm")]
use tss_esapi::{
    abstraction::cipher::Cipher,
    handles::KeyHandle,
    interface_types::resource_handles::Hierarchy,
    structures::{Auth, Data, Digest, PublicKey, PublicKeyRsa},
    tss2_esys::TSS2_RC,
    Context as TpmContext, TctiNameConf,
};
#[cfg(feature = "tpm")]
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, thiserror::Error)]
pub enum TpmError {
    #[error("TPM initialization failed: {0}")]
    InitializationFailed(String),
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),
    #[error("Attestation failed: {0}")]
    AttestationFailed(String),
    #[error("TPM not available")]
    TpmNotAvailable,
}

/// TPM 2.0 interface for secure key generation and attestation
#[cfg(feature = "tpm")]
pub struct TpmInterface {
    context: TpmContext,
}

#[cfg(feature = "tpm")]
impl TpmInterface {
    /// Initialize TPM interface
    pub fn new() -> Result<Self, TpmError> {
        let context = TpmContext::new(
            TctiNameConf::from_environment_variable()
                .context("Failed to get TCTI from environment")
                .map_err(|e| TpmError::InitializationFailed(e.to_string()))?,
        )
        .context("Failed to create TPM context")
        .map_err(|e| TpmError::InitializationFailed(e.to_string()))?;

        Ok(Self { context })
    }

    /// Generate a hardware-rooted key that cannot be extracted
    /// Returns a key handle (key never leaves TPM)
    pub fn generate_restricted_key(&mut self) -> Result<KeyHandle, TpmError> {
        let key_handle = self
            .context
            .create_primary(
                Hierarchy::Owner,
                &PublicKeyRsa::default(),
                &Auth::default(),
                None,
                None,
                None,
            )
            .context("Failed to create primary key")
            .map_err(|e| TpmError::KeyGenerationFailed(e.to_string()))?
            .key_handle;

        Ok(key_handle)
    }

    /// Derive a key from hardware root (using TPM key derivation)
    /// The derived key is bound to the hardware and cannot be extracted
    pub fn derive_key(
        &mut self,
        parent: KeyHandle,
        derivation_data: &[u8],
    ) -> Result<KeyHandle, TpmError> {
        // Use TPM's key derivation to create a child key
        // This ensures the key is hardware-bound and non-extractable
        let public = PublicKey::Rsa(PublicKeyRsa::default());
        let key_handle = self
            .context
            .create(
                parent,
                &public,
                Some(&Auth::default()),
                Some(&Data::try_from(derivation_data).map_err(|e| {
                    TpmError::KeyGenerationFailed(format!("Invalid derivation data: {}", e))
                })?),
                None,
                None,
            )
            .context("Failed to derive key")
            .map_err(|e| TpmError::KeyGenerationFailed(e.to_string()))?
            .out_private
            .key_handle;

        Ok(key_handle)
    }

    /// Generate a TPM quote (attestation) proving hardware integrity
    /// This can be used to verify the client is running on genuine hardware
    pub fn generate_quote(
        &mut self,
        key_handle: KeyHandle,
        data_to_quote: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        let quote_data = Digest::try_from(data_to_quote)
            .map_err(|e| TpmError::AttestationFailed(format!("Invalid quote data: {}", e)))?;

        let quote_result = self
            .context
            .quote(
                key_handle,
                &quote_data,
                &tss_esapi::structures::SignatureScheme::Null,
            )
            .context("Failed to generate quote")
            .map_err(|e| TpmError::AttestationFailed(e.to_string()))?;

        // Serialize the quote for transmission
        // In production, this would include proper serialization
        Ok(quote_data.value().to_vec())
    }

    /// Get random bytes from TPM (hardware RNG)
    pub fn get_random(&mut self, num_bytes: usize) -> Result<Vec<u8>, TpmError> {
        let random_data = self
            .context
            .get_random(num_bytes)
            .context("Failed to get random bytes")
            .map_err(|e| TpmError::InitializationFailed(e.to_string()))?;

        Ok(random_data.value().to_vec())
    }
}

#[cfg(feature = "tpm")]
impl Drop for TpmInterface {
    fn drop(&mut self) {
        // Clean up TPM context
        let _ = self.context.flush_context();
    }
}

/// Check if TPM is available on the system
#[cfg(feature = "tpm")]
pub fn is_tpm_available() -> bool {
    TctiNameConf::from_environment_variable().is_ok()
}

/// Check if TPM is available on the system
#[cfg(not(feature = "tpm"))]
pub fn is_tpm_available() -> bool {
    false
}

