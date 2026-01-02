use crate::node::ConsensusNode;
use pbem_network::traffic::{NetworkPacket, PacketType};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Network interface for consensus node
pub struct NodeNetwork {
    /// Consensus node (wrapped in Arc for sharing)
    node: Arc<ConsensusNode>,
    /// Listening address
    listen_addr: SocketAddr,
}

#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Node error: {0}")]
    NodeError(#[from] crate::node::NodeError),
}

impl NodeNetwork {
    /// Create a new network interface
    pub fn new(node: ConsensusNode, listen_addr: SocketAddr) -> Self {
        Self {
            node: Arc::new(node),
            listen_addr,
        }
    }

    /// Start listening for connections
    pub async fn start(&self) -> Result<(), NetworkError> {
        let listener = TcpListener::bind(self.listen_addr).await?;
        let node = Arc::clone(&self.node);

        loop {
            let (stream, _) = listener.accept().await?;
            let node = Arc::clone(&node);
            tokio::spawn(async move {
                if let Err(e) = Self::handle_connection(stream, node).await {
                    eprintln!("Connection error: {}", e);
                }
            });
        }
    }

    /// Handle a connection
    async fn handle_connection(
        mut stream: TcpStream,
        node: Arc<ConsensusNode>,
    ) -> Result<(), NetworkError> {
        let mut buffer = vec![0u8; 4096];

        loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                break; // Connection closed
            }

            // Parse packet
            if let Ok(packet) = NetworkPacket::from_bytes(&buffer[..n]) {
                // Process message if it's a message packet
                if packet.packet_type() == PacketType::Message {
                    let _result = node.process_message(packet).await?;
                    // In production, would send result back
                }
            }
        }

        Ok(())
    }
}
