use pbem_protocol::message::ProtocolMessage;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Constant packet size for all network traffic
/// Prevents size-based correlation
pub const PACKET_SIZE: usize = 4096;

/// Network packet with constant size
#[derive(Clone, Serialize, Deserialize)]
pub struct NetworkPacket {
    /// Packet type
    packet_type: PacketType,
    /// Payload (message or cover traffic)
    payload: Vec<u8>,
    /// Padding to ensure constant size
    padding: Vec<u8>,
}

/// Packet types
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketType {
    /// Actual protocol message
    Message,
    /// Cover traffic (dummy data)
    Cover,
    /// Consensus vote
    ConsensusVote,
    /// Heartbeat
    Heartbeat,
}

/// Cover traffic generator
pub struct CoverTrafficGenerator {
    /// Last cover traffic generation time
    last_generation: SystemTime,
    /// Generation interval
    interval: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum TrafficError {
    #[error("Invalid packet size")]
    InvalidSize,
    #[error("Serialization failed: {0}")]
    SerializationFailed(String),
    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),
}

impl NetworkPacket {
    /// Create a packet from a protocol message
    pub fn from_message(message: ProtocolMessage) -> Result<Self, TrafficError> {
        let message_bytes = message
            .to_bytes()
            .map_err(|e| TrafficError::SerializationFailed(e.to_string()))?;

        Self::create_packet(PacketType::Message, message_bytes)
    }

    /// Create a cover traffic packet
    pub fn cover_traffic() -> Self {
        let mut cover_data = vec![0u8; PACKET_SIZE / 2];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut cover_data);

        Self::create_packet(PacketType::Cover, cover_data).unwrap()
    }

    /// Create a consensus vote packet
    pub fn consensus_vote(vote_data: Vec<u8>) -> Result<Self, TrafficError> {
        Self::create_packet(PacketType::ConsensusVote, vote_data)
    }

    /// Create a heartbeat packet
    pub fn heartbeat() -> Self {
        let heartbeat_data = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_le_bytes()
            .to_vec();

        Self::create_packet(PacketType::Heartbeat, heartbeat_data).unwrap()
    }

    /// Create a packet with specified type and payload
    fn create_packet(
        packet_type: PacketType,
        payload: Vec<u8>,
    ) -> Result<Self, TrafficError> {
        // Calculate padding needed
        let type_size = bincode::serialize(&packet_type)
            .map(|v| v.len())
            .unwrap_or(1);
        let base_size = type_size + payload.len();

        let padding_size = if base_size < PACKET_SIZE {
            PACKET_SIZE - base_size
        } else {
            return Err(TrafficError::InvalidSize);
        };

        let mut padding = vec![0u8; padding_size];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut padding);

        Ok(Self {
            packet_type,
            payload,
            padding,
        })
    }

    /// Get packet type
    pub fn packet_type(&self) -> PacketType {
        self.packet_type
    }

    /// Extract protocol message from packet (if it's a message packet)
    pub fn extract_message(&self) -> Result<ProtocolMessage, TrafficError> {
        if self.packet_type != PacketType::Message {
            return Err(TrafficError::DeserializationFailed(
                "Packet is not a message".to_string(),
            ));
        }

        ProtocolMessage::from_bytes(&self.payload)
            .map_err(|e| TrafficError::DeserializationFailed(e.to_string()))
    }

    /// Serialize packet to bytes (constant size)
    pub fn to_bytes(&self) -> Result<Vec<u8>, TrafficError> {
        let serialized = bincode::serialize(self)
            .map_err(|e| TrafficError::SerializationFailed(e.to_string()))?;

        // Ensure constant size
        if serialized.len() > PACKET_SIZE {
            return Err(TrafficError::InvalidSize);
        }

        // Pad to exact size
        let mut result = serialized;
        if result.len() < PACKET_SIZE {
            result.resize(PACKET_SIZE, 0);
        }

        Ok(result)
    }

    /// Deserialize packet from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, TrafficError> {
        if data.len() != PACKET_SIZE {
            return Err(TrafficError::InvalidSize);
        }

        // Try to deserialize (may have padding)
        for end in (0..=data.len()).rev() {
            if let Ok(packet) = bincode::deserialize::<NetworkPacket>(&data[..end]) {
                return Ok(packet);
            }
        }

        Err(TrafficError::DeserializationFailed(
            "Could not deserialize packet".to_string(),
        ))
    }

    /// Verify packet format
    pub fn verify_format(&self) -> bool {
        self.to_bytes()
            .map(|bytes| bytes.len() == PACKET_SIZE)
            .unwrap_or(false)
    }
}

impl CoverTrafficGenerator {
    /// Create a new cover traffic generator
    pub fn new(interval: Duration) -> Self {
        Self {
            last_generation: SystemTime::now(),
            interval,
        }
    }

    /// Check if cover traffic should be generated
    pub fn should_generate(&self) -> bool {
        self.last_generation
            .elapsed()
            .map(|elapsed| elapsed >= self.interval)
            .unwrap_or(true)
    }

    /// Generate cover traffic packet
    pub fn generate(&mut self) -> NetworkPacket {
        self.last_generation = SystemTime::now();
        NetworkPacket::cover_traffic()
    }

    /// Generate cover traffic if interval elapsed
    pub fn generate_if_needed(&mut self) -> Option<NetworkPacket> {
        if self.should_generate() {
            Some(self.generate())
        } else {
            None
        }
    }
}

impl Default for CoverTrafficGenerator {
    fn default() -> Self {
        Self::new(Duration::from_secs(5)) // Generate cover traffic every 5 seconds
    }
}

