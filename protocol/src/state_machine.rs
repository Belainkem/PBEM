use crate::consensus::{ConsensusProtocol, ConsensusStatus, NodeId};
use crate::message::ProtocolMessage;
use pbem_crypto::key_derivation::KeyDerivation;
use pbem_crypto::zkp::{EncryptionProof, EncryptionStatement, EncryptionWitness, ZkpSystem};
use pbem_identity::EphemeralIdentity;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Protocol state machine states
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolState {
    /// Initial state
    Idle,
    /// Preparing to send message
    PreparingSend,
    /// Message sent, waiting for consensus
    WaitingConsensus,
    /// Message accepted by consensus
    MessageAccepted,
    /// Message rejected by consensus
    MessageRejected,
    /// Waiting to receive message
    WaitingReceive,
    /// Message received and decrypted
    MessageReceived,
    /// Forward secrecy key rotation in progress
    RotatingKeys,
    /// Cryptographic deletion triggered
    Deleting,
}

/// Protocol state machine for message flows
pub struct ProtocolStateMachine {
    /// Current state
    state: ProtocolState,
    /// Current message (if any)
    current_message: Option<ProtocolMessage>,
    /// Key derivation context
    key_derivation: Option<KeyDerivation>,
    /// Identity
    identity: Option<EphemeralIdentity>,
    /// Consensus protocol
    consensus: Option<ConsensusProtocol>,
    /// Current epoch
    epoch: u64,
    /// Round ID for consensus
    round_id: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum StateMachineError {
    #[error("Invalid state transition: {0}")]
    InvalidTransition(String),
    #[error("State machine not initialized")]
    NotInitialized,
    #[error("Message operation failed: {0}")]
    MessageOperationFailed(String),
}

impl ProtocolStateMachine {
    /// Create a new state machine
    pub fn new() -> Self {
        Self {
            state: ProtocolState::Idle,
            current_message: None,
            key_derivation: None,
            identity: None,
            consensus: None,
            epoch: 0,
            round_id: 0,
        }
    }

    /// Initialize state machine with identity and key derivation
    pub fn initialize(
        &mut self,
        identity: EphemeralIdentity,
        key_derivation: KeyDerivation,
        consensus: ConsensusProtocol,
    ) -> Result<(), StateMachineError> {
        if self.state != ProtocolState::Idle {
            return Err(StateMachineError::InvalidTransition(
                "Can only initialize from Idle state".to_string(),
            ));
        }

        // Verify identity is valid
        identity
            .verify()
            .map_err(|e| StateMachineError::MessageOperationFailed(e.to_string()))?;

        self.identity = Some(identity);
        self.key_derivation = Some(key_derivation);
        self.consensus = Some(consensus);
        self.state = ProtocolState::Idle; // Still idle, ready to send/receive

        Ok(())
    }

    /// Start sending a message
    pub fn start_send(&mut self) -> Result<(), StateMachineError> {
        if self.state != ProtocolState::Idle {
            return Err(StateMachineError::InvalidTransition(
                "Can only send from Idle state".to_string(),
            ));
        }

        self.state = ProtocolState::PreparingSend;
        Ok(())
    }

    /// Complete message preparation and send
    pub fn complete_send(
        &mut self,
        message: ProtocolMessage,
    ) -> Result<(), StateMachineError> {
        if self.state != ProtocolState::PreparingSend {
            return Err(StateMachineError::InvalidTransition(
                "Must be in PreparingSend state".to_string(),
            ));
        }

        self.current_message = Some(message.clone());
        self.state = ProtocolState::WaitingConsensus;

        // Submit to consensus
        if let Some(ref mut consensus) = self.consensus {
            // Get node ID from identity
            let node_id = self.get_node_id()?;
            // Note: ZKP verification happens in consensus, not here
            // This is just state management
        }

        Ok(())
    }

    /// Handle consensus result
    pub fn handle_consensus_result(
        &mut self,
        status: ConsensusStatus,
    ) -> Result<(), StateMachineError> {
        if self.state != ProtocolState::WaitingConsensus {
            return Err(StateMachineError::InvalidTransition(
                "Must be in WaitingConsensus state".to_string(),
            ));
        }

        match status {
            ConsensusStatus::Accepted => {
                self.state = ProtocolState::MessageAccepted;
                // Clear message (not stored)
                self.current_message = None;
            }
            ConsensusStatus::Rejected => {
                self.state = ProtocolState::MessageRejected;
                // Clear message
                self.current_message = None;
            }
            ConsensusStatus::Pending => {
                // Still waiting
            }
        }

        Ok(())
    }

    /// Start receiving a message
    pub fn start_receive(&mut self) -> Result<(), StateMachineError> {
        if self.state != ProtocolState::Idle {
            return Err(StateMachineError::InvalidTransition(
                "Can only receive from Idle state".to_string(),
            ));
        }

        self.state = ProtocolState::WaitingReceive;
        Ok(())
    }

    /// Complete message reception and decryption
    pub fn complete_receive(
        &mut self,
        message: ProtocolMessage,
    ) -> Result<(), StateMachineError> {
        if self.state != ProtocolState::WaitingReceive {
            return Err(StateMachineError::InvalidTransition(
                "Must be in WaitingReceive state".to_string(),
            ));
        }

        // Verify consensus accepted this message
        if let Some(ref consensus) = self.consensus {
            let status = consensus
                .get_consensus_status(message.message_id())
                .unwrap_or(ConsensusStatus::Pending);

            if status != ConsensusStatus::Accepted {
                return Err(StateMachineError::MessageOperationFailed(
                    "Message not accepted by consensus".to_string(),
                ));
            }
        }

        self.current_message = Some(message);
        self.state = ProtocolState::MessageReceived;

        Ok(())
    }

    /// Trigger forward secrecy key rotation
    pub fn trigger_key_rotation(&mut self) -> Result<(), StateMachineError> {
        if self.state == ProtocolState::RotatingKeys {
            return Ok(()); // Already rotating
        }

        self.state = ProtocolState::RotatingKeys;

        // Rotate keys
        if let Some(ref mut kd) = self.key_derivation {
            kd.rotate_session_key()
                .map_err(|e| StateMachineError::MessageOperationFailed(e.to_string()))?;
        }

        // Advance epoch
        if let Some(ref mut consensus) = self.consensus {
            consensus.advance_epoch();
            self.epoch = consensus.current_epoch();
        }

        self.state = ProtocolState::Idle;
        Ok(())
    }

    /// Trigger cryptographic deletion
    /// This makes messages undecryptable by erasing keys
    pub fn trigger_deletion(&mut self) -> Result<(), StateMachineError> {
        self.state = ProtocolState::Deleting;

        // Erase session keys (makes messages undecryptable)
        if let Some(ref mut kd) = self.key_derivation {
            kd.rotate_session_key()
                .map_err(|e| StateMachineError::MessageOperationFailed(e.to_string()))?;
        }

        // Clear current message
        self.current_message = None;

        self.state = ProtocolState::Idle;
        Ok(())
    }

    /// Reset to idle state
    pub fn reset_to_idle(&mut self) {
        self.state = ProtocolState::Idle;
        self.current_message = None;
    }

    /// Get current state
    pub fn state(&self) -> ProtocolState {
        self.state
    }

    /// Get current message (if any)
    pub fn current_message(&self) -> Option<&ProtocolMessage> {
        self.current_message.as_ref()
    }

    /// Get current epoch
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Get next round ID
    pub fn next_round_id(&mut self) -> u64 {
        self.round_id += 1;
        self.round_id
    }

    /// Get node ID from identity
    fn get_node_id(&self) -> Result<NodeId, StateMachineError> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(StateMachineError::NotInitialized)?;

        let mut node_id = [0u8; 32];
        node_id.copy_from_slice(identity.public_id());
        Ok(node_id)
    }
}

impl Default for ProtocolStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

