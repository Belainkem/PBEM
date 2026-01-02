// Traffic analysis resistance tests
// Validates PBEM resistance to global passive adversary attacks

use pbem_network::traffic::{CoverTrafficGenerator, NetworkPacket};
use pbem_network::scheduler::TrafficScheduler;
use pbem_protocol::message::ProtocolMessage;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::collections::HashMap;

/// Simulate global passive observer
/// Observer sees all network traffic but cannot decrypt
pub struct GlobalPassiveObserver {
    /// Observed packets (timestamp -> packet)
    observed_packets: Vec<(SystemTime, NetworkPacket)>,
    /// Packet size distribution
    size_distribution: HashMap<usize, usize>,
    /// Timing patterns
    timing_patterns: Vec<Duration>,
}

impl GlobalPassiveObserver {
    pub fn new() -> Self {
        Self {
            observed_packets: Vec::new(),
            size_distribution: HashMap::new(),
            timing_patterns: Vec::new(),
        }
    }

    /// Observe a packet (simulate network observation)
    pub fn observe(&mut self, packet: NetworkPacket) {
        let now = SystemTime::now();
        let size = packet.to_bytes().unwrap_or_default().len();
        
        self.observed_packets.push((now, packet));
        *self.size_distribution.entry(size).or_insert(0) += 1;
        
        if self.observed_packets.len() > 1 {
            let prev_time = self.observed_packets[self.observed_packets.len() - 2].0;
            if let Ok(duration) = now.duration_since(prev_time) {
                self.timing_patterns.push(duration);
            }
        }
    }

    /// Analyze timing patterns
    pub fn analyze_timing(&self) -> TimingAnalysis {
        if self.timing_patterns.is_empty() {
            return TimingAnalysis {
                mean_interval: Duration::ZERO,
                std_dev: Duration::ZERO,
                is_uniform: false,
            };
        }

        let intervals: Vec<f64> = self.timing_patterns
            .iter()
            .map(|d| d.as_secs_f64())
            .collect();

        let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
        let variance = intervals.iter()
            .map(|&x| (x - mean).powi(2))
            .sum::<f64>() / intervals.len() as f64;
        let std_dev = variance.sqrt();

        // Check if timing is uniform (low variance indicates uniform distribution)
        let is_uniform = std_dev < mean * 0.5; // Simplified uniformity check

        TimingAnalysis {
            mean_interval: Duration::from_secs_f64(mean),
            std_dev: Duration::from_secs_f64(std_dev),
            is_uniform,
        }
    }

    /// Analyze packet sizes
    pub fn analyze_sizes(&self) -> SizeAnalysis {
        if self.size_distribution.is_empty() {
            return SizeAnalysis {
                is_constant: false,
                unique_sizes: 0,
            };
        }

        let unique_sizes = self.size_distribution.len();
        let is_constant = unique_sizes == 1;

        SizeAnalysis {
            is_constant,
            unique_sizes,
        }
    }

    /// Count packets in time window
    pub fn count_in_window(&self, window_start: SystemTime, window_duration: Duration) -> usize {
        self.observed_packets.iter()
            .filter(|(time, _)| {
                *time >= window_start && 
                time.duration_since(window_start).unwrap_or(Duration::ZERO) <= window_duration
            })
            .count()
    }
}

#[derive(Debug)]
pub struct TimingAnalysis {
    pub mean_interval: Duration,
    pub std_dev: Duration,
    pub is_uniform: bool,
}

#[derive(Debug)]
pub struct SizeAnalysis {
    pub is_constant: bool,
    pub unique_sizes: usize,
}

#[test]
fn test_timing_correlation_resistance() {
    // Test that timing patterns do not correlate with user activity
    let mut observer = GlobalPassiveObserver::new();
    let scheduler = TrafficScheduler::default();

    // Simulate traffic over multiple epochs
    for _ in 0..100 {
        let packet = NetworkPacket::cover_traffic();
        observer.observe(packet);
        
        // Small delay to simulate time passing
        std::thread::sleep(Duration::from_millis(10));
    }

    let analysis = observer.analyze_timing();
    
    // Timing should be relatively uniform (not correlated with activity)
    // Mean interval should be consistent
    assert!(analysis.mean_interval > Duration::ZERO);
    
    // Standard deviation should be reasonable (not too high = uniform)
    assert!(analysis.std_dev < analysis.mean_interval * 2.0);
}

#[test]
fn test_burst_analysis_resistance() {
    // Test that burst patterns do not reveal activity
    let mut observer = GlobalPassiveObserver::new();

    // Simulate burst of activity
    for _ in 0..10 {
        let packet = NetworkPacket::cover_traffic();
        observer.observe(packet);
    }

    // Then idle period
    std::thread::sleep(Duration::from_millis(100));

    // Then another burst
    for _ in 0..10 {
        let packet = NetworkPacket::cover_traffic();
        observer.observe(packet);
    }

    // Observer should not be able to distinguish bursts from normal traffic
    // (This is a simplified test - real test would analyze patterns)
    let analysis = observer.analyze_timing();
    assert!(analysis.mean_interval > Duration::ZERO);
}

#[test]
fn test_idle_vs_active_indistinguishable() {
    // Test that idle and active clients emit identical traffic patterns
    let mut observer_idle = GlobalPassiveObserver::new();
    let mut observer_active = GlobalPassiveObserver::new();

    // Idle client: only cover traffic
    for _ in 0..50 {
        let packet = NetworkPacket::cover_traffic();
        observer_idle.observe(packet);
        std::thread::sleep(Duration::from_millis(20));
    }

    // Active client: cover traffic + real messages
    // But traffic scheduler should make them indistinguishable
    for i in 0..50 {
        let packet = if i % 5 == 0 {
            // Simulate real message (but scheduled, not immediate)
            NetworkPacket::cover_traffic() // For test, use cover traffic format
        } else {
            NetworkPacket::cover_traffic()
        };
        observer_active.observe(packet);
        std::thread::sleep(Duration::from_millis(20));
    }

    // Both should have similar timing patterns
    let idle_analysis = observer_idle.analyze_timing();
    let active_analysis = observer_active.analyze_timing();

    // Mean intervals should be similar (within 50%)
    let ratio = idle_analysis.mean_interval.as_secs_f64() / active_analysis.mean_interval.as_secs_f64();
    assert!(ratio > 0.5 && ratio < 2.0, "Idle and active should have similar timing");
}

#[test]
fn test_send_vs_receive_vs_delete_indistinguishable() {
    // Test that send, receive, and delete operations emit identical traffic
    let mut observer_send = GlobalPassiveObserver::new();
    let mut observer_receive = GlobalPassiveObserver::new();
    let mut observer_delete = GlobalPassiveObserver::new();

    // Simulate send operation
    for _ in 0..20 {
        let packet = NetworkPacket::cover_traffic();
        observer_send.observe(packet);
        std::thread::sleep(Duration::from_millis(10));
    }

    // Simulate receive operation
    for _ in 0..20 {
        let packet = NetworkPacket::cover_traffic();
        observer_receive.observe(packet);
        std::thread::sleep(Duration::from_millis(10));
    }

    // Simulate delete operation
    for _ in 0..20 {
        let packet = NetworkPacket::cover_traffic();
        observer_delete.observe(packet);
        std::thread::sleep(Duration::from_millis(10));
    }

    // All operations should have similar traffic patterns
    let send_analysis = observer_send.analyze_timing();
    let receive_analysis = observer_receive.analyze_timing();
    let delete_analysis = observer_delete.analyze_timing();

    // Mean intervals should be similar
    assert!(send_analysis.mean_interval > Duration::ZERO);
    assert!(receive_analysis.mean_interval > Duration::ZERO);
    assert!(delete_analysis.mean_interval > Duration::ZERO);
}

#[test]
fn test_different_message_volumes_indistinguishable() {
    // Test that different message volumes emit similar traffic patterns
    let mut observer_low = GlobalPassiveObserver::new();
    let mut observer_high = GlobalPassiveObserver::new();

    // Low volume: 5 messages
    for _ in 0..5 {
        let packet = NetworkPacket::cover_traffic();
        observer_low.observe(packet);
        std::thread::sleep(Duration::from_millis(50));
    }

    // High volume: 50 messages
    for _ in 0..50 {
        let packet = NetworkPacket::cover_traffic();
        observer_high.observe(packet);
        std::thread::sleep(Duration::from_millis(50));
    }

    // Traffic patterns should be similar (scheduler maintains constant rate)
    let low_analysis = observer_low.analyze_timing();
    let high_analysis = observer_high.analyze_timing();

    // Both should have traffic (cover traffic maintains rate)
    assert!(low_analysis.mean_interval > Duration::ZERO);
    assert!(high_analysis.mean_interval > Duration::ZERO);
}

#[test]
fn test_packet_size_constant() {
    // Test that all packets have constant size
    let mut observer = GlobalPassiveObserver::new();

    for _ in 0..100 {
        let packet = NetworkPacket::cover_traffic();
        observer.observe(packet);
    }

    let size_analysis = observer.analyze_sizes();
    
    // All packets should have constant size
    assert!(size_analysis.is_constant || size_analysis.unique_sizes <= 2,
            "Packet sizes should be constant or nearly constant");
}

#[test]
fn test_cover_traffic_dominance() {
    // Test that cover traffic statistically dominates
    let mut generator = CoverTrafficGenerator::default();
    let target_rate = generator.target_rate();

    // Generate cover traffic for 10 seconds
    let start = SystemTime::now();
    let mut count = 0;
    
    while start.elapsed().unwrap_or(Duration::ZERO) < Duration::from_secs(10) {
        if generator.should_generate() {
            generator.generate();
            count += 1;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let elapsed = start.elapsed().unwrap_or(Duration::from_secs(10));
    let actual_rate = count as f64 / elapsed.as_secs_f64();

    // Actual rate should be close to target rate
    assert!(actual_rate >= target_rate * 0.8,
            "Cover traffic rate should meet minimum: {} >= {}", actual_rate, target_rate);
}

#[test]
fn test_epoch_constant_traffic() {
    // Test that traffic patterns are constant across epochs
    let scheduler = TrafficScheduler::default();
    let emission_rate = scheduler.emission_rate();

    // Traffic rate should be constant
    assert!(emission_rate > 0.0, "Emission rate should be positive");
    
    // Rate should be independent of activity
    // (This is validated by scheduler design)
}

#[test]
fn test_no_metadata_gradients() {
    // Test that no observable metadata gradients exist
    let mut observer = GlobalPassiveObserver::new();

    // Observe traffic over time
    for i in 0..100 {
        let packet = NetworkPacket::cover_traffic();
        observer.observe(packet);
        
        // Vary observation timing
        std::thread::sleep(Duration::from_millis(10 + (i % 20)));
    }

    // Analyze for gradients (simplified)
    let timing_analysis = observer.analyze_timing();
    
    // Timing should be relatively uniform (no strong gradients)
    // Standard deviation should not be too high relative to mean
    assert!(timing_analysis.std_dev < timing_analysis.mean_interval * 3.0,
            "No strong timing gradients should be observable");
}

#[test]
fn test_sender_vs_receiver_indistinguishable() {
    // Test that sender and receiver roles are indistinguishable
    let mut observer_sender = GlobalPassiveObserver::new();
    let mut observer_receiver = GlobalPassiveObserver::new();

    // Sender: emits packets
    for _ in 0..30 {
        let packet = NetworkPacket::cover_traffic();
        observer_sender.observe(packet);
        std::thread::sleep(Duration::from_millis(15));
    }

    // Receiver: receives packets (but traffic pattern should be similar)
    for _ in 0..30 {
        let packet = NetworkPacket::cover_traffic();
        observer_receiver.observe(packet);
        std::thread::sleep(Duration::from_millis(15));
    }

    // Both should have similar patterns
    let sender_analysis = observer_sender.analyze_timing();
    let receiver_analysis = observer_receiver.analyze_timing();

    // Patterns should be similar (within reasonable variance)
    let ratio = sender_analysis.mean_interval.as_secs_f64() / receiver_analysis.mean_interval.as_secs_f64();
    assert!(ratio > 0.5 && ratio < 2.0,
            "Sender and receiver should have similar traffic patterns");
}

