// Example: PBEM Consensus Node
// This demonstrates running a consensus node

use pbem_protocol::consensus::{ConsensusProtocol, NodeId};
use pbem_server::node::ConsensusNode;
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("PBEM Consensus Node Example");

    // Create node ID
    let node_id: NodeId = [1u8; 32];
    
    // Known nodes (in production, would be configured)
    let all_nodes: Vec<NodeId> = vec![
        [1u8; 32],
        [2u8; 32],
        [3u8; 32],
    ];

    // Create consensus node
    let node = ConsensusNode::new(node_id, all_nodes, 1);
    println!("Consensus node created with ID: {:?}", node.node_id());

    // In production, would start network listener here
    // let network = NodeNetwork::new(node, "0.0.0.0:8080".parse()?);
    // network.start().await?;

    println!("Node ready (network listener not started in example)");
    Ok(())
}

