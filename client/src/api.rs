use crate::core::{ClientCore, ClientError};
use pbem_protocol::message::ProtocolMessage;

/// Public API for PBEM client
pub struct Client {
    core: ClientCore,
}

impl Client {
    /// Create a new client
    pub fn new() -> Result<Self, ClientError> {
        Ok(Self {
            core: ClientCore::new()?,
        })
    }

    /// Initialize client
    pub async fn initialize(
        &self,
        node_ids: Vec<pbem_protocol::consensus::NodeId>,
        fault_tolerance: usize,
    ) -> Result<(), ClientError> {
        self.core.initialize(node_ids, fault_tolerance).await
    }

    /// Send a message
    pub async fn send(&self, message: &[u8]) -> Result<ProtocolMessage, ClientError> {
        self.core.send_message(message).await
    }

    /// Receive a message
    pub async fn receive(&self, message: ProtocolMessage) -> Result<Vec<u8>, ClientError> {
        self.core.receive_message(message).await
    }

    /// Check if identity is expired
    pub async fn is_identity_expired(&self) -> bool {
        self.core.is_identity_expired().await
    }

    /// Rotate keys (forward secrecy)
    pub async fn rotate_keys(&self) -> Result<(), ClientError> {
        self.core.rotate_keys().await
    }

    /// Delete messages (cryptographic deletion)
    pub async fn delete_messages(&self) -> Result<(), ClientError> {
        self.core.delete_messages().await
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new().unwrap()
    }
}

