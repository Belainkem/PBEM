use crate::message::{ConsensusMetadata, ProtocolMessage};
use pbem_crypto::zkp::{EncryptionProof, EncryptionStatement, ZkpSystem, ZkpError, StatementContext};
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Consensus node identifier
pub type NodeId = [u8; 32];

/// Consensus vote on message validity
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vote {
    Accept,
    Reject,
}

/// Message validation result from a node
#[derive(Clone)]
pub struct ValidationResult {
    /// Node that produced this result
    node_id: NodeId,
    /// Vote on message validity
    vote: Vote,
    /// Timestamp of validation
    timestamp: u64,
}

impl ValidationResult {
    /// Get vote
    pub fn vote(&self) -> Vote {
        self.vote
    }

    /// Get node ID
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }
}

/// Consensus state for a message
/// Messages are validated but NOT stored
pub struct MessageConsensus {
    /// Message ID being validated
    message_id: [u8; 32],
    /// Validation results from nodes
    votes: HashMap<NodeId, ValidationResult>,
    /// Current consensus status
    status: ConsensusStatus,
    /// Epoch this message belongs to
    epoch: u64,
}

/// Consensus status
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsensusStatus {
    /// Consensus not yet reached
    Pending,
    /// Consensus reached: message is valid
    Accepted,
    /// Consensus reached: message is invalid
    Rejected,
}

/// Simplified BFT consensus (PBFT-inspired)
/// For v1: fixed set of nodes, simple majority voting
pub struct ConsensusProtocol {
    /// Known consensus nodes
    node_ids: Vec<NodeId>,
    /// Fault tolerance threshold (max Byzantine nodes)
    fault_tolerance: usize,
    /// Current epoch
    current_epoch: u64,
    /// Active consensus states (messages being validated)
    active_consensus: HashMap<[u8; 32], MessageConsensus>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConsensusError {
    #[error("ZKP verification failed: {0}")]
    ZkpVerificationFailed(#[from] ZkpError),
    #[error("Invalid message format")]
    InvalidMessageFormat,
    #[error("Consensus timeout")]
    ConsensusTimeout,
    #[error("Insufficient votes")]
    InsufficientVotes,
}

impl ConsensusProtocol {
    /// Create a new consensus protocol instance
    pub fn new(node_ids: Vec<NodeId>, fault_tolerance: usize) -> Self {
        Self {
            node_ids,
            fault_tolerance,
            current_epoch: 0,
            active_consensus: HashMap::new(),
        }
    }

    /// Validate a message and participate in consensus
    /// Returns validation result (does not store message)
    pub fn validate_message(
        &mut self,
        message: &ProtocolMessage,
        zkp_system: &dyn ZkpSystem,
        node_id: NodeId,
    ) -> Result<ValidationResult, ConsensusError> {
        // Verify message format
        if !message.verify_format() {
            return Ok(ValidationResult {
                node_id,
                vote: Vote::Reject,
                timestamp: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            });
        }

        // ENFORCEMENT: ZKP proof verification is mandatory - failure results in rejection
        // Create statement context from consensus metadata
        let context = StatementContext::new(
            message.consensus_metadata().round_id(),
            [0; 32], // Identity ID not available in consensus (anonymous)
            message.consensus_metadata().epoch(),
            Some(*message.message_id()),
        );

        let statement = EncryptionStatement::new(
            message.encrypted_payload().clone(),
            message.message_id().to_vec(),
            message.consensus_metadata().message_hash().to_vec(),
            context,
        );

        // ENFORCEMENT: Proof verification failure results in consensus rejection
        let proof_valid = zkp_system
            .verify_encryption(&statement, message.encryption_proof())
            .map_err(ConsensusError::ZkpVerificationFailed)?;

        // ENFORCEMENT: Invalid proofs are always rejected - no bypass possible
        let vote = if proof_valid {
            Vote::Accept
        } else {
            // Proof verification failed - message is rejected
            Vote::Reject
        };

        let result = ValidationResult {
            node_id,
            vote,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };

        // Record vote in consensus state
        self.record_vote(message.message_id(), result.clone())?;

        Ok(result)
    }

    /// Record a vote from a node
    fn record_vote(
        &mut self,
        message_id: &[u8; 32],
        vote: ValidationResult,
    ) -> Result<(), ConsensusError> {
        let consensus = self
            .active_consensus
            .entry(*message_id)
            .or_insert_with(|| MessageConsensus {
                message_id: *message_id,
                votes: HashMap::new(),
                status: ConsensusStatus::Pending,
                epoch: self.current_epoch,
            });

        consensus.votes.insert(vote.node_id, vote.clone());

        // Check if consensus reached
        self.update_consensus_status(message_id)?;

        Ok(())
    }

    /// Update consensus status based on votes
    fn update_consensus_status(
        &mut self,
        message_id: &[u8; 32],
    ) -> Result<(), ConsensusError> {
        let consensus = self
            .active_consensus
            .get_mut(message_id)
            .ok_or(ConsensusError::InsufficientVotes)?;

        if consensus.status != ConsensusStatus::Pending {
            return Ok(()); // Already decided
        }

        // Count votes
        let total_votes = consensus.votes.len();
        let accept_votes = consensus
            .votes
            .values()
            .filter(|v| v.vote == Vote::Accept)
            .count();
        let reject_votes = total_votes - accept_votes;

        // BFT consensus: need (N - f) votes where N is total nodes, f is fault tolerance
        let required_votes = self.node_ids.len() - self.fault_tolerance;

        if total_votes >= required_votes {
            if accept_votes > reject_votes {
                consensus.status = ConsensusStatus::Accepted;
            } else {
                consensus.status = ConsensusStatus::Rejected;
            }
        }

        Ok(())
    }

    /// Check if consensus reached for a message
    pub fn get_consensus_status(&self, message_id: &[u8; 32]) -> Option<ConsensusStatus> {
        self.active_consensus
            .get(message_id)
            .map(|c| c.status)
    }

    /// Get votes for a message
    pub fn get_votes(&self, message_id: &[u8; 32]) -> Vec<ValidationResult> {
        self.active_consensus
            .get(message_id)
            .map(|c| c.votes.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Clean up old consensus states (messages are not stored, only validation state)
    pub fn cleanup_old_consensus(&mut self, max_age_seconds: u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        self.active_consensus.retain(|_, consensus| {
            // Keep only recent consensus states
            now.saturating_sub(consensus.epoch) < max_age_seconds
        });
    }

    /// Advance to next epoch (for forward secrecy)
    pub fn advance_epoch(&mut self) {
        self.current_epoch += 1;
        // Clear consensus states from previous epoch
        self.active_consensus.clear();
    }

    /// Get current epoch
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }
}

impl MessageConsensus {
    /// Get message ID
    pub fn message_id(&self) -> &[u8; 32] {
        &self.message_id
    }

    /// Get consensus status
    pub fn status(&self) -> ConsensusStatus {
        self.status
    }

    /// Get epoch
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

