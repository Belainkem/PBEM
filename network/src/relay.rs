use crate::routing::{AnonymousNodeId, RouteInfo};
use crate::traffic::NetworkPacket;
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use std::collections::VecDeque;

/// Multi-hop relay system
/// Routes packets through fixed number of relays to prevent correlation
pub struct RelaySystem {
    /// Fixed hop count (minimum number of hops)
    hop_count: u8,
    /// Minimum delay per hop (milliseconds)
    min_delay_ms: u64,
    /// Maximum delay per hop (milliseconds)
    max_delay_ms: u64,
    /// Packets waiting at each hop
    hop_queues: Vec<Arc<RwLock<VecDeque<RelayPacket>>>>,
}

/// Packet in relay system
pub struct RelayPacket {
    /// The packet being relayed
    packet: NetworkPacket,
    /// Current hop number (0 = origin)
    current_hop: u8,
    /// Total hops required
    total_hops: u8,
    /// Next hop node ID
    next_hop: AnonymousNodeId,
    /// Final destination (encrypted, only visible at last hop)
    final_destination: Option<AnonymousNodeId>,
    /// Scheduled emission time (for delay)
    scheduled_time: SystemTime,
}

use std::sync::Arc;

impl RelaySystem {
    /// Create a new relay system
    /// 
    /// # Arguments
    /// * `hop_count` - Fixed number of hops (minimum 3 recommended)
    /// * `min_delay_ms` - Minimum delay per hop in milliseconds
    /// * `max_delay_ms` - Maximum delay per hop in milliseconds
    pub fn new(hop_count: u8, min_delay_ms: u64, max_delay_ms: u64) -> Self {
        let mut hop_queues = Vec::new();
        for _ in 0..=hop_count {
            hop_queues.push(Arc::new(RwLock::new(VecDeque::new())));
        }

        Self {
            hop_count,
            min_delay_ms,
            max_delay_ms,
            hop_queues,
        }
    }

    /// Add packet to relay system
    /// Packet will be routed through fixed number of hops
    pub async fn relay_packet(
        &self,
        packet: NetworkPacket,
        route_info: RouteInfo,
    ) -> Result<(), RelayError> {
        // Calculate random delay for first hop
        let delay = self.random_delay();
        let scheduled_time = SystemTime::now() + delay;

        let relay_packet = RelayPacket {
            packet,
            current_hop: 0,
            total_hops: self.hop_count,
            next_hop: route_info.next_hop(),
            final_destination: Some(route_info.destination()),
            scheduled_time,
        };

        // Add to first hop queue
        let mut queue = self.hop_queues[0].write().await;
        queue.push_back(relay_packet);

        Ok(())
    }

    /// Get packets ready for forwarding at current hop
    /// Returns packets that have completed their delay and are ready to forward
    pub async fn get_ready_packets(&self, hop: usize) -> Vec<RelayPacket> {
        if hop >= self.hop_queues.len() {
            return Vec::new();
        }

        let mut queue = self.hop_queues[hop].write().await;
        let mut ready = Vec::new();
        let now = SystemTime::now();

        // Collect packets that have completed delay
        let mut i = 0;
        while i < queue.len() {
            if queue[i].scheduled_time <= now {
                ready.push(queue.remove(i).unwrap());
            } else {
                i += 1;
            }
        }

        ready
    }

    /// Forward packet to next hop
    /// Applies delay and routes to next relay
    pub async fn forward_packet(
        &self,
        mut relay_packet: RelayPacket,
        next_hop: AnonymousNodeId,
    ) -> Result<(), RelayError> {
        if relay_packet.current_hop >= relay_packet.total_hops {
            // Packet has completed all hops
            return Ok(());
        }

        // Calculate random delay for next hop
        let delay = self.random_delay();
        relay_packet.scheduled_time = SystemTime::now() + delay;
        relay_packet.current_hop += 1;
        relay_packet.next_hop = next_hop;

        // Add to next hop queue
        let next_hop_idx = relay_packet.current_hop as usize;
        if next_hop_idx < self.hop_queues.len() {
            let mut queue = self.hop_queues[next_hop_idx].write().await;
            queue.push_back(relay_packet);
        }

        Ok(())
    }

    /// Generate random delay within range
    /// Delay is independent of packet content
    fn random_delay(&self) -> Duration {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let delay_ms = rng.gen_range(self.min_delay_ms..=self.max_delay_ms);
        Duration::from_millis(delay_ms)
    }

    /// Get fixed hop count
    pub fn hop_count(&self) -> u8 {
        self.hop_count
    }
}

impl RelayPacket {
    /// Get the packet
    pub fn packet(&self) -> &NetworkPacket {
        &self.packet
    }

    /// Get current hop number
    pub fn current_hop(&self) -> u8 {
        self.current_hop
    }

    /// Get total hops required
    pub fn total_hops(&self) -> u8 {
        self.total_hops
    }

    /// Get next hop node ID
    pub fn next_hop(&self) -> AnonymousNodeId {
        self.next_hop
    }

    /// Check if packet has completed all hops
    pub fn is_complete(&self) -> bool {
        self.current_hop >= self.total_hops
    }

    /// Get final destination (only available at last hop)
    pub fn final_destination(&self) -> Option<AnonymousNodeId> {
        if self.current_hop >= self.total_hops {
            self.final_destination
        } else {
            None // Destination hidden until last hop
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("Relay error: {0}")]
    RelayError(String),
    #[error("Invalid hop count")]
    InvalidHopCount,
    #[error("Packet not ready")]
    PacketNotReady,
}

impl Default for RelaySystem {
    fn default() -> Self {
        // Default: 3 hops, 100-500ms delay per hop
        Self::new(3, 100, 500)
    }
}

