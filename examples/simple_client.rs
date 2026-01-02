// Example: Simple PBEM client
// This demonstrates basic client usage

use pbem_client::api::Client;
use pbem_protocol::consensus::NodeId;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("PBEM Simple Client Example");

    // Create client
    let client = Client::new()?;

    // Initialize with dummy node IDs (in production, these would be real consensus nodes)
    let node_ids: Vec<NodeId> = vec![
        [1u8; 32],
        [2u8; 32],
        [3u8; 32],
    ];
    client.initialize(node_ids, 1).await?;

    // Send a message
    let message = b"Hello, PBEM!";
    println!("Sending message: {:?}", message);
    let protocol_message = client.send(message).await?;
    println!("Message sent, ID: {:?}", protocol_message.message_id());

    // Check identity status
    if client.is_identity_expired().await {
        println!("Warning: Identity expired");
    } else {
        println!("Identity is valid");
    }

    Ok(())
}

