use pbem_crypto::zkp::{RealZkpSystem, ZkpSystem};
use pbem_network::routing::{AnonymousNodeId, AnonymousRouter, node_id_from_identity};
use pbem_network::traffic::{CoverTrafficGenerator, NetworkPacket, PacketType};
use pbem_protocol::consensus::{ConsensusProtocol, ConsensusStatus, NodeId, Vote};
use pbem_protocol::message::ProtocolMessage;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Consensus node for PBEM network
pub struct ConsensusNode {
    /// Node identifier
    node_id: NodeId,
    /// Consensus protocol instance
    consensus: Arc<RwLock<ConsensusProtocol>>,
    /// ZKP system for verification
    zkp_system: Arc<dyn ZkpSystem + Send + Sync>,
    /// Anonymous router
    router: Arc<RwLock<AnonymousRouter>>,
    /// Cover traffic generator
    cover_traffic: Arc<RwLock<CoverTrafficGenerator>>,
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("Consensus error: {0}")]
    ConsensusError(#[from] pbem_protocol::consensus::ConsensusError),
    #[error("Message error: {0}")]
    MessageError(#[from] pbem_protocol::message::MessageError),
    #[error("Invalid packet")]
    InvalidPacket,
}

impl ConsensusNode {
    /// Create a new consensus node
    pub fn new(
        node_id: NodeId,
        all_node_ids: Vec<NodeId>,
        fault_tolerance: usize,
    ) -> Self {
        let consensus = ConsensusProtocol::new(all_node_ids.clone(), fault_tolerance);

        // Initialize router
        let local_node_id = node_id_from_identity(&node_id);
        let known_nodes: Vec<AnonymousNodeId> = all_node_ids
            .iter()
            .map(|&id| {
                let mut anon_id = [0u8; 32];
                anon_id.copy_from_slice(&id[..32.min(id.len())]);
                anon_id
            })
            .collect();
        let router = AnonymousRouter::new(local_node_id, known_nodes);

        Self {
            node_id,
            consensus: Arc::new(RwLock::new(consensus)),
            zkp_system: Arc::new(RealZkpSystem::new()),
            router: Arc::new(RwLock::new(router)),
            cover_traffic: Arc::new(RwLock::new(CoverTrafficGenerator::default())),
        }
    }

    /// Process an incoming message packet
    /// Validates message and participates in consensus
    /// Does NOT store the message
    /// Cover traffic messages are processed identically to real messages
    pub async fn process_message(
        &self,
        packet: NetworkPacket,
    ) -> Result<ValidationResult, NodeError> {
        // Extract message from packet
        // Note: Cover traffic uses same format, so extraction may succeed or fail
        // Both cases are handled identically
        let message_result = packet.extract_message();

        match message_result {
            Ok(message) => {
                // Validate message format
                if !message.verify_format() {
                    return Ok(ValidationResult {
                        node_id: self.node_id,
                        vote: Vote::Reject,
                    });
                }

                // Participate in consensus (cover traffic participates identically)
                let mut consensus = self.consensus.write().await;
                let result = consensus.validate_message(&message, self.zkp_system.as_ref(), self.node_id)?;

                Ok(ValidationResult {
                    node_id: self.node_id,
                    vote: result.vote(),
                })
            }
            Err(_) => {
                // Packet may be cover traffic or invalid
                // Process identically - no special handling
                // Cover traffic that doesn't parse as message is still valid cover traffic
                Ok(ValidationResult {
                    node_id: self.node_id,
                    vote: Vote::Reject, // Invalid format, but processed normally
                })
            }
        }
    }

    /// Get consensus status for a message
    pub async fn get_consensus_status(
        &self,
        message_id: &[u8; 32],
    ) -> Option<ConsensusStatus> {
        let consensus = self.consensus.read().await;
        consensus.get_consensus_status(message_id)
    }

    /// Generate cover traffic packet
    pub async fn generate_cover_traffic(&self) -> Option<NetworkPacket> {
        let mut generator = self.cover_traffic.write().await;
        generator.generate_if_needed()
    }

    /// Clean up old consensus states
    pub async fn cleanup(&self, max_age_seconds: u64) {
        let mut consensus = self.consensus.write().await;
        consensus.cleanup_old_consensus(max_age_seconds);
    }

    /// Advance epoch (for forward secrecy)
    pub async fn advance_epoch(&self) {
        let mut consensus = self.consensus.write().await;
        consensus.advance_epoch();
    }

    /// Get node ID
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }
}

/// Validation result from a node
pub struct ValidationResult {
    /// Node that produced this result
    pub node_id: NodeId,
    /// Vote on message validity
    pub vote: Vote,
}

