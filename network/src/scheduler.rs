use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

/// Epoch-based traffic scheduler
/// Ensures constant traffic rate independent of user activity
pub struct TrafficScheduler {
    /// Current epoch
    current_epoch: u64,
    /// Epoch duration (fixed interval)
    epoch_duration: Duration,
    /// Traffic slots per epoch (fixed number)
    slots_per_epoch: usize,
    /// Slot duration (epoch_duration / slots_per_epoch)
    slot_duration: Duration,
    /// Queue of packets to emit
    packet_queue: Arc<RwLock<VecDeque<ScheduledPacket>>>,
    /// Last slot emission time
    last_slot_time: Arc<RwLock<SystemTime>>,
}

/// Packet scheduled for emission
pub struct ScheduledPacket {
    /// The packet to emit
    packet: crate::traffic::NetworkPacket,
    /// Target slot (within epoch)
    target_slot: usize,
    /// Epoch when packet should be emitted
    target_epoch: u64,
}

impl TrafficScheduler {
    /// Create a new traffic scheduler
    /// 
    /// # Arguments
    /// * `epoch_duration` - Duration of each epoch
    /// * `slots_per_epoch` - Number of traffic slots per epoch
    pub fn new(epoch_duration: Duration, slots_per_epoch: usize) -> Self {
        let slot_duration = epoch_duration / slots_per_epoch as u32;
        
        Self {
            current_epoch: 0,
            epoch_duration,
            slots_per_epoch,
            slot_duration,
            packet_queue: Arc::new(RwLock::new(VecDeque::new())),
            last_slot_time: Arc::new(RwLock::new(SystemTime::now())),
        }
    }

    /// Get current epoch number
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Calculate current epoch from system time
    fn calculate_epoch(&self, now: SystemTime) -> u64 {
        let elapsed = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        (elapsed.as_secs() / self.epoch_duration.as_secs()) as u64
    }

    /// Calculate current slot within epoch
    fn calculate_slot(&self, now: SystemTime) -> usize {
        let elapsed = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let epoch_elapsed = elapsed.as_secs() % self.epoch_duration.as_secs();
        let slot = (epoch_elapsed * self.slots_per_epoch as u64) / self.epoch_duration.as_secs();
        slot as usize
    }

    /// Schedule a packet for emission
    /// Packets are queued and emitted at scheduled slot times
    pub async fn schedule_packet(
        &self,
        packet: crate::traffic::NetworkPacket,
    ) -> Result<(), SchedulerError> {
        let now = SystemTime::now();
        let current_epoch = self.calculate_epoch(now);
        let current_slot = self.calculate_slot(now);

        // Schedule for next available slot (round-robin within epoch)
        let target_slot = (current_slot + 1) % self.slots_per_epoch;
        let target_epoch = if target_slot < current_slot {
            current_epoch + 1
        } else {
            current_epoch
        };

        let scheduled = ScheduledPacket {
            packet,
            target_slot,
            target_epoch,
        };

        let mut queue: tokio::sync::RwLockWriteGuard<'_, VecDeque<ScheduledPacket>> = self.packet_queue.write().await;
        queue.push_back(scheduled);

        Ok(())
    }

    /// Get packets ready for emission in current slot
    /// Returns packets that should be emitted now
    pub async fn get_ready_packets(&self) -> Vec<crate::traffic::NetworkPacket> {
        let now = SystemTime::now();
        let current_epoch = self.calculate_epoch(now);
        let current_slot = self.calculate_slot(now);

        let mut queue: tokio::sync::RwLockWriteGuard<'_, VecDeque<ScheduledPacket>> = self.packet_queue.write().await;
        let mut ready = Vec::new();

        // Collect packets ready for current slot
        let mut i = 0;
        while i < queue.len() {
            let scheduled = &queue[i];
            if scheduled.target_epoch == current_epoch && scheduled.target_slot == current_slot {
                ready.push(scheduled.packet.clone());
                queue.remove(i);
            } else if scheduled.target_epoch < current_epoch {
                // Past epoch, emit immediately
                ready.push(scheduled.packet.clone());
                queue.remove(i);
            } else {
                i += 1;
            }
        }

        ready
    }

    /// Check if it's time to emit a slot
    /// Returns true if slot duration has elapsed
    pub async fn should_emit_slot(&self) -> bool {
        let now = SystemTime::now();
        let last_time = *self.last_slot_time.read().await;
        
        if let Ok(elapsed) = now.duration_since(last_time) {
            elapsed >= self.slot_duration
        } else {
            true
        }
    }

    /// Mark slot as emitted
    pub async fn mark_slot_emitted(&self) {
        let mut last_time = self.last_slot_time.write().await;
        *last_time = SystemTime::now();
    }

    /// Get next slot emission time
    pub async fn next_slot_time(&self) -> SystemTime {
        let last_time = *self.last_slot_time.read().await;
        last_time + self.slot_duration
    }

    /// Get number of queued packets
    pub async fn queue_length(&self) -> usize {
        let queue: tokio::sync::RwLockReadGuard<'_, VecDeque<ScheduledPacket>> = self.packet_queue.read().await;
        queue.len()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SchedulerError {
    #[error("Scheduler error: {0}")]
    SchedulerError(String),
}

impl Default for TrafficScheduler {
    fn default() -> Self {
        // Default: 10 second epochs, 10 slots per epoch (1 packet per second constant rate)
        // This ensures constant traffic rate independent of user activity
        Self::new(Duration::from_secs(10), 10)
    }
}

impl TrafficScheduler {
    /// Get constant packet emission rate (packets per second)
    pub fn emission_rate(&self) -> f64 {
        self.slots_per_epoch as f64 / self.epoch_duration.as_secs_f64()
    }

    /// Ensure constant rate is maintained
    /// This is called periodically to maintain traffic shape
    pub async fn maintain_constant_rate(&self) {
        // If queue is empty, schedule cover traffic to maintain rate
        let queue_len = self.queue_length().await;
        if queue_len == 0 {
            // Schedule cover traffic to maintain constant rate
            // This ensures traffic pattern is constant even when idle
            let cover_packet = crate::traffic::NetworkPacket::cover_traffic();
            let _ = self.schedule_packet(cover_packet).await;
        }
    }
}

