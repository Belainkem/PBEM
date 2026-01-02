# Eraser.io System Architecture Prompt for PBEM

Use this prompt in Eraser.io to generate a comprehensive system architecture diagram for PBEM (Private Blockchain-Enabled Messaging).

## Prompt for Eraser.io:

```
Create a system architecture diagram for PBEM (Private Blockchain-Enabled Messaging), a secure messaging system with the following components and architecture:

## System Overview
PBEM is a distributed messaging system that assumes all servers, networks, and operating systems are hostile. It uses hardware-rooted identities, zero-knowledge proofs, and Byzantine Fault Tolerant consensus.

## Client Architecture (Left Side)
- **User Interface Layer**: Top layer showing user interactions
- **Client Application**: Main application component with:
  - Client Core (state management)
  - Client API (public interface)
  - Protocol State Machine (message flow states)
- **Crypto Module**: Cryptographic operations
  - Encryption/Decryption (AES-GCM, optional post-quantum Kyber)
  - Key Derivation (HKDF, forward secrecy)
  - ZKP System (proof generation/verification)
- **Identity Module**: Ephemeral identity management
  - Identity generation
  - Expiration tracking
  - Activity monitoring
- **Hardware Abstraction Layer (HAL)**: 
  - TPM 2.0 interface (optional)
  - Software fallback
  - Key generation and storage
- **Network Module**: 
  - Traffic scheduler (constant-rate emission)
  - Cover traffic generator
  - Anonymous routing
  - Packet obfuscation

## Network Layer (Center)
- **Untrusted Network**: Cloud/Internet (shown as hostile environment)
- **Anonymous Routing**: Multi-hop routing with encrypted metadata
- **Constant-Size Packets**: All packets are 4KB (no size correlation)
- **Cover Traffic**: Fake packets mixed with real messages

## Consensus Network (Right Side)
- **Consensus Nodes** (3-7 nodes shown): Byzantine Fault Tolerant network
  - Each node has:
    - Message validator
    - ZKP verifier
    - BFT consensus engine
    - Message status tracker
- **Node Communication**: P2P network between consensus nodes
- **Consensus Protocol**: BFT voting on message acceptance

## Data Flows (Show with arrows)

### Message Send Flow:
1. User → Client API → Client Core
2. Client Core → Identity Module (verify identity)
3. Client Core → Key Derivation → Hardware (derive message key)
4. Client Core → Crypto Module (encrypt message)
5. Client Core → ZKP System (generate proof)
6. Client Core → Network Module (create packet)
7. Network Module → Anonymous Routing → Consensus Nodes
8. Consensus Nodes → ZKP Verifier (verify proof)
9. Consensus Nodes → BFT Consensus (vote)
10. Consensus Nodes → Network (broadcast acceptance)

### Message Receive Flow:
1. Consensus Nodes → Network → Anonymous Routing
2. Network → Client Core (receive packet)
3. Client Core → Consensus Status Check
4. Client Core → ZKP System (verify proof)
5. Client Core → Key Derivation → Hardware (derive key)
6. Client Core → Crypto Module (decrypt)
7. Client Core → User (deliver plaintext)

## Security Boundaries (Show with dashed boxes)
- **Trust Boundary 1**: Hardware (TPM/Secure Enclave) - trusted
- **Trust Boundary 2**: Client Application - partially trusted
- **Trust Boundary 3**: Network - untrusted (shown in red)
- **Trust Boundary 4**: Consensus Nodes - Byzantine fault tolerant (up to f malicious nodes)

## Key Architectural Features to Highlight:
1. **Hardware Root of Trust**: TPM/Secure Enclave at the bottom
2. **Ephemeral Identities**: No persistent storage, auto-expire
3. **Zero-Knowledge Proofs**: Mandatory for all messages
4. **Proof-Bound Execution**: Operations fail without valid proofs
5. **Constant-Size Traffic**: All packets are 4KB
6. **Cover Traffic**: Fake packets hide real message patterns
7. **BFT Consensus**: Byzantine fault tolerant (handles up to f malicious nodes)
8. **Forward Secrecy**: Key rotation destroys old keys
9. **Cryptographic Deletion**: Keys destroyed = messages undecryptable

## Component Relationships:
- Client connects to multiple Consensus Nodes (3-7 nodes)
- Consensus Nodes form a P2P network
- All network traffic goes through Anonymous Routing
- Cover Traffic is generated continuously
- Hardware provides root keys for all cryptographic operations

## Visual Style:
- Use different colors for:
  - Trusted components (green/blue)
  - Untrusted network (red/orange)
  - Consensus nodes (blue/purple)
  - Hardware (dark green)
- Show data encryption with lock icons
- Show ZKP proofs with checkmark icons
- Show consensus votes with voting icons
- Use dashed lines for trust boundaries
- Use solid arrows for data flow
- Use different arrow styles for different flow types

## Layout:
- Left: Client Architecture (stacked vertically)
- Center: Network Layer (horizontal flow)
- Right: Consensus Network (nodes in a network topology)
- Bottom: Hardware Layer (foundation)
- Top: User Interface

Include labels for all major components and data flows.
```

## Additional Details for Eraser.io:

### Component Specifications:

**Client Components:**
- Client API (REST-like interface)
- Client Core (business logic)
- Protocol State Machine (Idle, PreparingSend, WaitingConsensus, etc.)
- Key Derivation (session keys, message keys)
- Encryption Module (AES-GCM, optional PQ crypto)
- ZKP System (proof generation/verification)
- Identity Manager (ephemeral identity lifecycle)
- Network Interface (packet creation, scheduling)
- Traffic Scheduler (constant-rate emission)

**Consensus Node Components:**
- Message Validator (format checking)
- ZKP Verifier (proof verification)
- BFT Consensus Engine (voting, agreement)
- Message Status Tracker (accepted/rejected/pending)
- Network Interface (P2P communication)

**Hardware Components:**
- TPM 2.0 (if available)
- Secure Enclave (alternative)
- Hardware RNG (random number generation)
- Key Storage (non-extractable keys)

### Data Flow Details:

**Message Structure:**
- Encrypted Payload (4KB constant size)
- ZKP Proof (proof of correct encryption)
- Consensus Metadata (epoch, round_id, message_hash)
- Message ID (32-byte hash)

**Network Packet Structure:**
- Protocol Message (wrapped)
- Routing Metadata (encrypted)
- Padding (to constant size)
- Obfuscation Nonce

### Security Properties to Emphasize:

1. **No Persistent Storage**: Messages exist only through consensus
2. **Hardware-Bound**: Keys never leave hardware
3. **Proof-Bound**: All operations require valid ZKP proofs
4. **Metadata Resistant**: Constant-size traffic, cover traffic, anonymous routing
5. **Forward Secrecy**: Keys rotated and destroyed
6. **Byzantine Fault Tolerant**: Handles up to f malicious nodes

### Network Topology:

- Client connects to all consensus nodes (not just one)
- Consensus nodes form a fully connected P2P network
- Anonymous routing uses multiple hops
- Cover traffic is generated independently

## Usage Instructions:

1. Go to [Eraser.io](https://eraser.io)
2. Create a new diagram
3. Paste the prompt above into the AI assistant
4. The system will generate the architecture diagram
5. You can refine by asking for specific details or adjustments

## Refinement Prompts:

If you need to adjust the diagram, use these prompts:

- "Make the trust boundaries more prominent"
- "Show the ZKP proof flow more clearly"
- "Add more detail to the consensus voting process"
- "Highlight the cover traffic generation"
- "Show the key derivation hierarchy"
- "Add labels for all data flows"
- "Make the hardware layer more prominent"
- "Show the message lifecycle states"

