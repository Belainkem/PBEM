use crate::traffic::NetworkPacket;
use crate::routing::AnonymousNodeId;
use std::collections::VecDeque;
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use std::sync::Arc;

/// Batch mixing window system
/// Queues packets and mixes them before forwarding to prevent timing correlation
pub struct MixingWindow {
    /// Window duration (e.g., 1 second)
    window_duration: Duration,
    /// Packets in current window
    packet_queue: Arc<RwLock<VecDeque<MixingPacket>>>,
    /// Window start time
    window_start: Arc<RwLock<SystemTime>>,
    /// Next window emission time
    next_emission: Arc<RwLock<SystemTime>>,
}

/// Packet in mixing window
pub struct MixingPacket {
    /// The packet to mix
    packet: NetworkPacket,
    /// Destination node
    destination: AnonymousNodeId,
    /// Arrival time in window
    arrival_time: SystemTime,
}

impl MixingWindow {
    /// Create a new mixing window
    /// 
    /// # Arguments
    /// * `window_duration` - Duration of each mixing window
    pub fn new(window_duration: Duration) -> Self {
        let now = SystemTime::now();
        Self {
            window_duration,
            packet_queue: Arc::new(RwLock::new(VecDeque::new())),
            window_start: Arc::new(RwLock::new(now)),
            next_emission: Arc::new(RwLock::new(now + window_duration)),
        }
    }

    /// Add packet to mixing window
    /// Packet will be mixed with others in current window
    pub async fn add_packet(
        &self,
        packet: NetworkPacket,
        destination: AnonymousNodeId,
    ) -> Result<(), MixingError> {
        let now = SystemTime::now();
        let mixing_packet = MixingPacket {
            packet,
            destination,
            arrival_time: now,
        };

        let mut queue = self.packet_queue.write().await;
        queue.push_back(mixing_packet);

        Ok(())
    }

    /// Check if current window is complete and ready for emission
    pub async fn is_window_ready(&self) -> bool {
        let now = SystemTime::now();
        let next_emission = *self.next_emission.read().await;
        now >= next_emission
    }

    /// Get mixed packets from current window
    /// Returns packets in random order (mixed)
    pub async fn get_mixed_packets(&self) -> Vec<(NetworkPacket, AnonymousNodeId)> {
        if !self.is_window_ready().await {
            return Vec::new();
        }

        let mut queue = self.packet_queue.write().await;
        let mut packets: Vec<(NetworkPacket, AnonymousNodeId)> = queue
            .iter()
            .map(|mp| (mp.packet.clone(), mp.destination))
            .collect();

        // Shuffle packets (random order within batch)
        use rand::seq::SliceRandom;
        use rand::thread_rng;
        let mut rng = thread_rng();
        packets.shuffle(&mut rng);

        // Clear queue and start new window
        queue.clear();
        let now = SystemTime::now();
        *self.window_start.write().await = now;
        *self.next_emission.write().await = now + self.window_duration;

        packets
    }

    /// Get number of packets in current window
    pub async fn window_size(&self) -> usize {
        let queue = self.packet_queue.read().await;
        queue.len()
    }

    /// Get time until next window emission
    pub async fn time_until_emission(&self) -> Duration {
        let now = SystemTime::now();
        let next_emission = *self.next_emission.read().await;
        if now < next_emission {
            next_emission.duration_since(now).unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MixingError {
    #[error("Mixing error: {0}")]
    MixingError(String),
}

impl Default for MixingWindow {
    fn default() -> Self {
        // Default: 1 second mixing windows
        Self::new(Duration::from_secs(1))
    }
}

