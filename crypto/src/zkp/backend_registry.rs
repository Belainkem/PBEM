use crate::zkp::backend::{ProofBackend, BackendError};

/// Backend registry for swappable ZKP backends
/// Allows switching backends without protocol changes
pub struct BackendRegistry {
    /// Available backends
    backends: Vec<Box<dyn ProofBackend>>,
}

impl BackendRegistry {
    /// Create a new backend registry
    pub fn new() -> Self {
        Self {
            backends: Vec::new(),
        }
    }

    /// Register a backend
    pub fn register(&mut self, backend: Box<dyn ProofBackend>) {
        self.backends.push(backend);
    }

    /// Get backend by name
    pub fn get_backend(&self, name: &str) -> Option<&dyn ProofBackend> {
        self.backends.iter().find(|b| b.name() == name).map(|b| b.as_ref())
    }

    /// Get default backend (first registered)
    pub fn default_backend(&self) -> Option<&dyn ProofBackend> {
        self.backends.first().map(|b| b.as_ref())
    }

    /// List all available backends
    pub fn list_backends(&self) -> Vec<&str> {
        self.backends.iter().map(|b| b.name()).collect()
    }
}

impl Default for BackendRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Backend factory for creating backends
pub trait BackendFactory: Send + Sync {
    /// Create a new backend instance
    fn create(&self) -> Result<Box<dyn ProofBackend>, BackendError>;

    /// Get backend name
    fn name(&self) -> &str;

    /// Get backend version
    fn version(&self) -> u8;
}

