use pbem_crypto::encryption::{EncryptionContext, EncryptedMessage};
use pbem_crypto::key_derivation::{KeyDerivation, MessageKey};
use pbem_crypto::zkp::{EncryptionProof, EncryptionStatement, EncryptionWitness, RealZkpSystem, ZkpSystem, StatementContext};
use pbem_hardware::HardwareAbstractionLayer;
use pbem_identity::{EphemeralIdentity, IdentityError};
use pbem_network::routing::{AnonymousNodeId, AnonymousRouter, node_id_from_identity};
use pbem_network::traffic::{CoverTrafficGenerator, NetworkPacket};
use pbem_network::scheduler::TrafficScheduler;
use pbem_protocol::consensus::{ConsensusProtocol, ConsensusStatus, NodeId};
use pbem_protocol::message::ProtocolMessage;
use pbem_protocol::state_machine::{ProtocolStateMachine, ProtocolState};
use std::sync::Arc;
use tokio::sync::RwLock;

/// PBEM client core
pub struct ClientCore {
    /// Hardware abstraction layer
    hal: Arc<RwLock<HardwareAbstractionLayer>>,
    /// Ephemeral identity
    identity: Arc<RwLock<Option<EphemeralIdentity>>>,
    /// Key derivation
    key_derivation: Arc<RwLock<Option<KeyDerivation>>>,
    /// Protocol state machine
    state_machine: Arc<RwLock<ProtocolStateMachine>>,
    /// Consensus protocol
    consensus: Arc<RwLock<Option<ConsensusProtocol>>>,
    /// Anonymous router
    router: Arc<RwLock<Option<AnonymousRouter>>>,
    /// ZKP system
    zkp_system: Arc<dyn ZkpSystem + Send + Sync>,
    /// Cover traffic generator
    cover_traffic: Arc<RwLock<CoverTrafficGenerator>>,
    /// Traffic scheduler (epoch-based emission)
    traffic_scheduler: Arc<RwLock<TrafficScheduler>>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("Identity error: {0}")]
    IdentityError(#[from] IdentityError),
    #[error("Key derivation error: {0}")]
    KeyDerivationError(#[from] pbem_crypto::key_derivation::KeyDerivationError),
    #[error("Encryption error: {0}")]
    EncryptionError(#[from] pbem_crypto::encryption::EncryptionError),
    #[error("ZKP error: {0}")]
    ZkpError(#[from] pbem_crypto::zkp::ZkpError),
    #[error("Protocol error: {0}")]
    ProtocolError(#[from] pbem_protocol::state_machine::StateMachineError),
    #[error("Message error: {0}")]
    MessageError(#[from] pbem_protocol::message::MessageError),
    #[error("Client not initialized")]
    NotInitialized,
}

impl ClientCore {
    /// Create a new client core
    pub fn new() -> Result<Self, ClientError> {
        let hal = HardwareAbstractionLayer::new()
            .map_err(|e| ClientError::IdentityError(IdentityError::HardwareError(e)))?;

        Ok(Self {
            hal: Arc::new(RwLock::new(hal)),
            identity: Arc::new(RwLock::new(None)),
            key_derivation: Arc::new(RwLock::new(None)),
            state_machine: Arc::new(RwLock::new(ProtocolStateMachine::new())),
            consensus: Arc::new(RwLock::new(None)),
            router: Arc::new(RwLock::new(None)),
            zkp_system: Arc::new(RealZkpSystem::new()),
            cover_traffic: Arc::new(RwLock::new(CoverTrafficGenerator::default())),
            traffic_scheduler: Arc::new(RwLock::new(TrafficScheduler::default())),
        })
    }

    /// Initialize client with identity
    pub async fn initialize(
        &self,
        node_ids: Vec<NodeId>,
        fault_tolerance: usize,
    ) -> Result<(), ClientError> {
        // Generate ephemeral identity
        let mut hal = self.hal.write().await;
        let identity = EphemeralIdentity::generate(&mut *hal, None)?;
        drop(hal);

        // Initialize key derivation
        // Note: KeyDerivation takes ownership of HAL, so we need to create a new one
        // In production, this would be handled differently
        let hal_for_kd = HardwareAbstractionLayer::new()
            .map_err(|e| ClientError::IdentityError(IdentityError::HardwareError(e)))?;
        let key_derivation = KeyDerivation::new(hal_for_kd, &identity)?;

        // Initialize consensus
        let consensus = ConsensusProtocol::new(node_ids, fault_tolerance);

        // Initialize router
        let local_node_id = node_id_from_identity(identity.public_id());
        let known_nodes: Vec<AnonymousNodeId> = node_ids
            .iter()
            .map(|&id| {
                let mut anon_id = [0u8; 32];
                anon_id.copy_from_slice(&id[..32.min(id.len())]);
                anon_id
            })
            .collect();
        let router = AnonymousRouter::new(local_node_id, known_nodes);

        // Initialize state machine
        let mut state_machine = self.state_machine.write().await;
        state_machine.initialize(identity.clone(), key_derivation.clone(), consensus.clone())?;
        drop(state_machine);

        // Store components
        *self.identity.write().await = Some(identity);
        *self.key_derivation.write().await = Some(key_derivation);
        *self.consensus.write().await = Some(consensus);
        *self.router.write().await = Some(router);

        Ok(())
    }

    /// Send a message
    pub async fn send_message(&self, plaintext: &[u8]) -> Result<ProtocolMessage, ClientError> {
        // Check identity is valid
        let identity = self.identity.read().await;
        let identity = identity.as_ref().ok_or(ClientError::NotInitialized)?;
        identity.verify()?;
        drop(identity);

        // Update activity to prevent expiration
        let mut identity = self.identity.write().await;
        if let Some(ref mut id) = *identity {
            id.update_activity();
        }
        drop(identity);

        // Get key derivation
        let mut key_derivation = self.key_derivation.write().await;
        let key_derivation = key_derivation.as_mut().ok_or(ClientError::NotInitialized)?;

        // Derive message key
        let message_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let message_key = key_derivation.derive_message_key(message_id)?;

        // Create encryption context
        let enc_ctx = EncryptionContext::new(message_key.clone());

        // Encrypt message
        let encrypted = enc_ctx.encrypt(plaintext)?;

        // Generate ZKP proof (MANDATORY - operation fails if proof generation fails)
        // Create statement context (binds proof to session, identity, epoch)
        let identity = self.identity.read().await;
        let identity = identity.as_ref().ok_or(ClientError::NotInitialized)?;
        let identity_id = *identity.public_id();
        drop(identity);

        let state_machine = self.state_machine.read().await;
        let epoch = state_machine.epoch();
        let session_id = state_machine.next_round_id(); // Use round_id as session identifier
        drop(state_machine);

        let mut message_id_bytes = [0u8; 32];
        message_id_bytes[0..8].copy_from_slice(&message_id.to_le_bytes());

        let statement_context = StatementContext::new(
            session_id,
            identity_id,
            epoch,
            Some(message_id_bytes),
        );

        let statement = EncryptionStatement::new(
            encrypted.clone(),
            message_id.to_le_bytes().to_vec(),
            message_id.to_le_bytes().to_vec(),
            statement_context.clone(),
        );

        let mut witness = EncryptionWitness::new(
            message_key,
            plaintext.to_vec(),
            enc_ctx,
        );

        // Bind witness to context (prevents cross-context reuse)
        witness.bind(statement_context)
            .map_err(|e| ClientError::ZkpError(
                pbem_crypto::zkp::ZkpError::InvalidWitness(format!("Context binding failed: {:?}", e))
            ))?;

        // ENFORCEMENT: Proof generation is mandatory - failure results in operation rejection
        let proof = self.zkp_system.prove_encryption(&statement, &witness)
            .map_err(|e| ClientError::ZkpError(e))?;
        
        // ENFORCEMENT: Verify proof can be verified (sanity check)
        let proof_valid = self.zkp_system.verify_encryption(&statement, &proof)
            .map_err(|e| ClientError::ZkpError(e))?;
        
        if !proof_valid {
            return Err(ClientError::ZkpError(
                pbem_crypto::zkp::ZkpError::ProofGenerationFailed(
                    "Generated proof failed verification".to_string()
                )
            ));
        }

        // Get state machine
        let mut state_machine = self.state_machine.write().await;
        let epoch = state_machine.epoch();
        let round_id = state_machine.next_round_id();

        // Create protocol message
        // Note: ProtocolMessage::new only takes encrypted, proof, epoch, round_id
        // Additional proofs (key_usage, ratchet, deletion) are not part of message format in v1.3
        let protocol_message = ProtocolMessage::new(encrypted, proof, epoch, round_id);

        // Schedule message for emission (not immediate)
        // This decouples message creation from network emission timing
        let packet = NetworkPacket::from_message(protocol_message.clone())
            .map_err(|e| ClientError::MessageError(
                pbem_protocol::message::MessageError::SerializationFailed(e.to_string())
            ))?;
        
        let scheduler = self.traffic_scheduler.write().await;
        scheduler.schedule_packet(packet).await
            .map_err(|e| ClientError::MessageError(
                pbem_protocol::message::MessageError::SerializationFailed(e.to_string())
            ))?;
        drop(scheduler);

        // Update state machine
        state_machine.start_send()?;
        state_machine.complete_send(protocol_message.clone())?;

        Ok(protocol_message)
    }

    /// Receive and decrypt a message
    pub async fn receive_message(
        &self,
        message: ProtocolMessage,
    ) -> Result<Vec<u8>, ClientError> {
        // Verify message format
        if !message.verify_format() {
            return Err(ClientError::MessageError(
                pbem_protocol::message::MessageError::InvalidSize,
            ));
        }

        // Check consensus accepted this message
        let consensus = self.consensus.read().await;
        if let Some(ref consensus) = *consensus {
            let status = consensus
                .get_consensus_status(message.message_id())
                .unwrap_or(ConsensusStatus::Pending);

            if status != ConsensusStatus::Accepted {
                return Err(ClientError::ProtocolError(
                    pbem_protocol::state_machine::StateMachineError::MessageOperationFailed(
                        "Message not accepted by consensus".to_string(),
                    ),
                ));
            }
        }
        drop(consensus);

        // Get key derivation
        let mut key_derivation = self.key_derivation.write().await;
        let key_derivation = key_derivation.as_mut().ok_or(ClientError::NotInitialized)?;

        // Derive message key (would need message_id from metadata in production)
        // For v1, we'll use a simplified approach
        let message_id = u64::from_le_bytes(
            message.message_id()[0..8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        let message_key = key_derivation.derive_message_key(message_id)?;

        // Create decryption context
        let enc_ctx = EncryptionContext::new(message_key);

        // Decrypt (would need KEM secret key in production)
        // For v1, this is a placeholder
        // In production, KEM keys would be exchanged separately
        Err(ClientError::EncryptionError(
            pbem_crypto::encryption::EncryptionError::DecryptionFailed(
                "KEM key exchange not implemented in v1".to_string(),
            ),
        ))
    }

    /// Generate cover traffic packet
    /// Cover traffic is also scheduled, not emitted immediately
    /// Cover traffic must be protocol-valid and indistinguishable
    pub async fn generate_cover_traffic(&self) -> Option<NetworkPacket> {
        let mut generator = self.cover_traffic.write().await;
        
        // Ensure minimum cover traffic rate is maintained
        let cover_packets = generator.ensure_minimum_rate();
        
        if !cover_packets.is_empty() {
            // Schedule all cover traffic packets for emission
            let scheduler = self.traffic_scheduler.write().await;
            for packet in &cover_packets {
                let _ = scheduler.schedule_packet(packet.clone()).await;
            }
            drop(scheduler);
            cover_packets.first().cloned()
        } else if let Some(packet) = generator.generate_if_needed() {
            // Schedule cover traffic for emission
            let scheduler = self.traffic_scheduler.write().await;
            let _ = scheduler.schedule_packet(packet.clone()).await;
            drop(scheduler);
            Some(packet)
        } else {
            None
        }
    }

    /// Get packets ready for emission (called by network layer)
    /// Returns packets scheduled for current slot
    pub async fn get_ready_packets(&self) -> Vec<NetworkPacket> {
        let scheduler = self.traffic_scheduler.read().await;
        scheduler.get_ready_packets().await
    }

    /// Check if slot should be emitted
    pub async fn should_emit_slot(&self) -> bool {
        let scheduler = self.traffic_scheduler.read().await;
        scheduler.should_emit_slot().await
    }

    /// Mark slot as emitted
    pub async fn mark_slot_emitted(&self) {
        let scheduler = self.traffic_scheduler.read().await;
        scheduler.mark_slot_emitted().await;
    }

    /// Check if identity is expired
    pub async fn is_identity_expired(&self) -> bool {
        let identity = self.identity.read().await;
        identity
            .as_ref()
            .map(|id| id.is_expired())
            .unwrap_or(true)
    }

    /// Get current state
    pub async fn state(&self) -> ProtocolState {
        let state_machine = self.state_machine.read().await;
        state_machine.state()
    }

    /// Trigger key rotation (forward secrecy)
    pub async fn rotate_keys(&self) -> Result<(), ClientError> {
        let mut state_machine = self.state_machine.write().await;
        state_machine.trigger_key_rotation()?;
        Ok(())
    }

    /// Trigger cryptographic deletion
    pub async fn delete_messages(&self) -> Result<(), ClientError> {
        let mut state_machine = self.state_machine.write().await;
        state_machine.trigger_deletion()?;
        Ok(())
    }
}

impl Default for ClientCore {
    fn default() -> Self {
        Self::new().unwrap()
    }
}

