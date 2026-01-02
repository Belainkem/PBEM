# PBEM Protocol Overview

## Identity Lifecycle

### Generation

1. **Hardware Root**: Identity is generated from hardware (TPM or secure enclave)
2. **Ephemeral Creation**: Identity is created when device comes online
3. **Hardware-Bound**: Identity is cryptographically bound to hardware and cannot be extracted
4. **Public Identity**: Only public identifier (hash) is shared, never private keys

### Active Period

1. **Activity Tracking**: Identity tracks last activity timestamp
2. **Automatic Extension**: Activity extends identity lifetime
3. **Online Requirement**: Identity exists only while device is online
4. **No Persistence**: Identity is not stored persistently

### Expiration

1. **Time-Based**: Identity expires after inactivity period (default: 24 hours)
2. **Automatic**: Expiration happens automatically, no user action required
3. **Non-Recoverable**: Once expired, identity cannot be recovered
4. **Key Erasure**: All keys associated with identity are erased

### Loss

1. **Permanent Loss**: Lost identities are permanently lost
2. **No Recovery**: No backup or recovery mechanism exists
3. **New Identity**: Must generate new identity to continue
4. **No History**: Previous identity's message history is inaccessible

## Message Lifecycle

### Creation

1. **Plaintext Input**: User provides plaintext message
2. **Key Derivation**: Unique message key is derived from session key
3. **Encryption**: Message is encrypted with hybrid post-quantum encryption
4. **ZKP Generation**: Zero-knowledge proof is generated proving correct encryption
5. **Protocol Message**: Encrypted message + proof + consensus metadata is created

### Transmission

1. **Constant Size**: Message is padded to constant size (4KB)
2. **Network Packet**: Message is wrapped in constant-size network packet
3. **Anonymous Routing**: Message is routed anonymously (no sender/receiver correlation)
4. **Cover Traffic**: Cover traffic is mixed with real messages

### Consensus Validation

1. **Node Reception**: Consensus nodes receive message
2. **ZKP Verification**: Each node verifies zero-knowledge proof
3. **Format Validation**: Message format is validated
4. **Vote**: Each node votes Accept or Reject
5. **Consensus**: BFT consensus determines if message is valid
6. **No Storage**: Message is validated but NOT stored

### Existence

1. **Consensus-Based**: Message exists only if consensus accepts it
2. **No Database**: Messages are not stored in databases
3. **Validation Only**: Consensus validates existence, does not store content
4. **Cryptographic Proof**: Message existence is proven by consensus, not storage

### Reception

1. **Consensus Check**: Receiver checks if consensus accepted message
2. **Key Derivation**: Receiver derives message key (if they have session key)
3. **Decryption**: Message is decrypted (if receiver has correct keys)
4. **Display**: Plaintext is displayed to user

### Deletion

1. **Cryptographic Deletion**: Keys are erased, making message undecryptable
2. **Key Rotation**: Forward secrecy key rotation destroys old keys
3. **Permanent**: Deletion is permanent and irreversible
4. **No Recovery**: Deleted messages cannot be recovered

## Consensus-Based Message Existence

### Principle

Messages do **not exist as stored data**. Messages exist only through **cryptographic consensus validation**.

### Process

1. **Proposal**: Message is proposed to consensus network
2. **Validation**: Consensus nodes validate message (ZKP, format, etc.)
3. **Voting**: Nodes vote on message validity
4. **Agreement**: BFT consensus reaches agreement
5. **Existence**: If consensus accepts, message "exists" (is valid)
6. **No Storage**: Message is not stored, only validated

### Properties

- **No Single Point of Failure**: No single node can fabricate message existence
- **Byzantine Fault Tolerant**: System tolerates up to f malicious nodes (out of 3f+1)
- **Cryptographic Proof**: Message existence is proven by consensus, not storage
- **Temporary**: Consensus state is temporary, messages are not permanently stored

### What Consensus Validates

- **ZKP Proof**: Zero-knowledge proof is valid
- **Message Format**: Message structure is correct
- **Constant Size**: Message is constant size
- **Metadata**: Consensus metadata is valid

### What Consensus Does NOT Do

- **Store Messages**: Messages are not stored
- **Reveal Content**: Message content is not revealed to nodes
- **Track History**: No message history is maintained
- **Identify Users**: Sender/receiver are not identified

## ZKP Enforcement Points (Formal)

### Where Proofs Are Required

1. **Message Encryption**
   - **Proof**: Correct encryption algorithm was used
   - **Proof**: Correct key was used (without revealing key)
   - **Proof**: No plaintext leakage occurred
   - **Proof**: Message size is within bounds

2. **Key Usage**
   - **Proof**: Correct key was used for operation
   - **Proof**: Key was derived correctly
   - **Proof**: Key is hardware-bound (if applicable)

3. **Forward Secrecy (Ratchet)**
   - **Proof**: Key rotation was performed correctly
   - **Proof**: Old keys were erased
   - **Proof**: New keys were derived correctly

4. **Cryptographic Deletion**
   - **Proof**: Keys were erased
   - **Proof**: Deletion was performed correctly
   - **Proof**: Messages are now undecryptable

### Proof Verification

1. **Client-Side**: Client generates proofs for all operations
2. **Server-Side**: Consensus nodes verify all proofs
3. **Rejection**: Invalid proofs result in operation rejection
4. **Mandatory**: Proofs cannot be skipped or bypassed

### Proof Properties

- **Zero-Knowledge**: Proofs reveal nothing about private inputs
- **Soundness**: Invalid operations cannot produce valid proofs
- **Completeness**: Valid operations always produce valid proofs
- **Succinct**: Proofs are small and efficient to verify

## ZKP Statements (Formal Specification)

### Statement 1: Encryption Correctness

**What is Proven**: Encryption was performed correctly using the correct key and algorithm.

**Public Inputs**:
- Encrypted message (ciphertext)
- Message key identifier (not the key itself)
- Encryption context metadata

**Private Inputs (Witness)**:
- Message key (actual key material)
- Plaintext (original message)
- Encryption context (nonce, etc.)

**Proof Structure**:
- Pedersen commitment to key: `C_key = g^key * h^r_key`
- Pedersen commitment to plaintext hash: `C_pt = g^hash(plaintext) * h^r_pt`
- Schnorr-style proof of knowledge of key and plaintext

**Soundness**: If encryption was incorrect or wrong key used, valid proof cannot be generated.

**Completeness**: If encryption was correct, valid proof can always be generated.

**Verification**: Verifier checks commitments and proofs without learning key or plaintext.

### Statement 2: Key Usage

**What is Proven**: Correct key was used for operation without revealing the key.

**Public Inputs**:
- Key identifier
- Operation context

**Private Inputs (Witness)**:
- Actual key material
- Operation details

**Proof Structure**:
- Pedersen commitment to key: `C_key = g^key * h^r`
- Schnorr-style proof of knowledge of key

**Soundness**: If wrong key was used, valid proof cannot be generated.

**Completeness**: If correct key was used, valid proof can always be generated.

**Verification**: Verifier checks commitment and proof without learning key.

### Statement 3: Forward Secrecy (Ratchet)

**What is Proven**: Key rotation was performed correctly, old keys were erased.

**Public Inputs**:
- New key identifier
- Epoch number
- Rotation context

**Private Inputs (Witness)**:
- Old key (before erasure)
- New key (after derivation)
- Rotation randomness

**Proof Structure**:
- Commitment to key derivation: proves new key derived from root
- Proof that old key is no longer accessible (erased)

**Soundness**: If rotation was incorrect or old keys not erased, valid proof cannot be generated.

**Completeness**: If rotation was correct, valid proof can always be generated.

**Verification**: Verifier checks rotation was performed correctly.

### Statement 4: Cryptographic Deletion

**What is Proven**: Keys were erased, making messages undecryptable.

**Public Inputs**:
- Deletion context
- Message identifiers (if any)

**Private Inputs (Witness)**:
- Keys that were erased
- Deletion operation details

**Proof Structure**:
- Proof that keys are no longer accessible
- Proof that deletion was performed correctly

**Soundness**: If deletion was incorrect, valid proof cannot be generated.

**Completeness**: If deletion was correct, valid proof can always be generated.

**Verification**: Verifier checks deletion was performed correctly.

## Trust Boundaries (Formal)

### Trusted Components

1. **TPM/Secure Enclave**
   - **Trust Assumption**: Hardware security module is secure and cannot be backdoored
   - **What is Trusted**: Key generation, key storage, attestation
   - **Violation Consequence**: Keys can be extracted, identities can be forged
   - **Mitigation**: Hardware attestation, verification of attestation

2. **Cryptographic Primitives**
   - **Trust Assumption**: Mathematical assumptions hold (discrete log hard, etc.)
   - **What is Trusted**: Encryption, signatures, hash functions, ZKP systems
   - **Violation Consequence**: Cryptography can be broken, security compromised
   - **Mitigation**: Post-quantum algorithms, multiple primitives

3. **ZKP System**
   - **Trust Assumption**: ZKP system is sound and complete
   - **What is Trusted**: Proof generation, proof verification
   - **Violation Consequence**: Invalid proofs accepted, security bypassed
   - **Mitigation**: Formal verification, independent audit

### Untrusted Components

1. **Servers**
   - **Assumption**: All servers are potentially malicious
   - **Protection**: ZKP proofs, consensus validation, no message storage
   - **Consequence if Trusted**: Servers could read messages, fabricate messages

2. **Networks**
   - **Assumption**: All network traffic is monitored
   - **Protection**: Encryption, constant-size traffic, cover traffic, anonymous routing
   - **Consequence if Trusted**: Traffic analysis, correlation, metadata leakage

3. **Operating Systems**
   - **Assumption**: OS may be compromised or malicious
   - **Protection**: Hardware-rooted keys, minimal OS interaction
   - **Consequence if Trusted**: Keys could be extracted, plaintext accessed

4. **Other Applications**
   - **Assumption**: Other applications may be malicious
   - **Protection**: Process isolation, hardware security
   - **Consequence if Trusted**: Keys could be stolen, messages intercepted

### Trust Boundary Violations

If trust boundaries are violated:

1. **Hardware Compromise**: Keys can be extracted, identities forged
   - **Detection**: Attestation verification fails
   - **Mitigation**: Reject clients without valid attestation

2. **Cryptographic Break**: Primitives can be broken
   - **Detection**: Proof verification fails, messages cannot be decrypted
   - **Mitigation**: Post-quantum algorithms, cryptographic agility

3. **ZKP System Failure**: Proofs can be forged or bypassed
   - **Detection**: Invalid proofs accepted, operations succeed without proofs
   - **Mitigation**: Formal verification, independent audit, multiple ZKP systems

## Explicit Assumptions

### Cryptographic Assumptions

1. **Discrete Logarithm Problem is Hard**
   - **Assumption**: Computing discrete logarithms in elliptic curve groups is computationally infeasible
   - **Used In**: Pedersen commitments, Schnorr proofs, key derivation
   - **If False**: Commitments can be opened, proofs can be forged

2. **Hash Functions are Collision-Resistant**
   - **Assumption**: Finding hash collisions is computationally infeasible
   - **Used In**: Message IDs, key derivation, commitments
   - **If False**: Message IDs can collide, keys can be derived incorrectly

3. **Post-Quantum Algorithms are Secure**
   - **Assumption**: Kyber KEM and Dilithium signatures resist quantum attacks
   - **Used In**: Hybrid encryption, post-quantum security
   - **If False**: Messages can be decrypted by quantum computers

4. **ZKP Systems are Sound and Complete**
   - **Assumption**: ZKP systems cannot produce valid proofs for false statements
   - **Used In**: All proof generation and verification
   - **If False**: Invalid operations can produce valid proofs

### Hardware Assumptions

1. **TPM 2.0 is Secure**
   - **Assumption**: TPM cannot be backdoored, keys cannot be extracted
   - **Used In**: Key generation, key storage, attestation
   - **If False**: Keys can be extracted, identities can be forged

2. **Secure Enclaves are Secure**
   - **Assumption**: Intel SGX, ARM TrustZone, Apple Secure Enclave are secure
   - **Used In**: Key generation, key storage (when TPM unavailable)
   - **If False**: Keys can be extracted, security compromised

3. **Hardware RNG is Secure**
   - **Assumption**: Hardware random number generators produce true randomness
   - **Used In**: Key generation, nonce generation, padding
   - **If False**: Keys can be predicted, security compromised

### Network Assumptions

1. **Some Network Connectivity Exists**
   - **Assumption**: Consensus nodes can communicate
   - **Used In**: Consensus protocol, message transmission
   - **If False**: System cannot function, messages cannot be sent/received

2. **Network May Be Monitored But Not Completely Blocked**
   - **Assumption**: Adversary can observe traffic but cannot block all communication
   - **Used In**: Network protocol design
   - **If False**: System may be unavailable, but security still holds

### Protocol Assumptions

1. **BFT Consensus is Secure**
   - **Assumption**: Byzantine fault-tolerant consensus tolerates up to f malicious nodes (out of 3f+1)
   - **Used In**: Message validation, consensus protocol
   - **If False**: Malicious nodes can fabricate messages, consensus can be broken

2. **Client Implementation is Correct**
   - **Assumption**: Client code is implemented correctly (no bugs)
   - **Used In**: All client operations
   - **If False**: Security vulnerabilities, incorrect behavior

3. **No Side-Channel Attacks**
   - **Assumption**: Timing, power, or other side-channel attacks are not feasible
   - **Used In**: All operations (limited protection)
   - **If False**: Keys or plaintext may be leaked through side channels

## Forward Secrecy Mechanism

### Key Ratchet

1. **Session Keys**: Long-lived session keys are used for communication
2. **Key Rotation**: Session keys are rotated periodically or after events
3. **Old Key Erasure**: Old session keys are erased and cannot be recovered
4. **New Key Derivation**: New session keys are derived from root key

### Message Keys

1. **Unique Per Message**: Each message uses a unique key derived from session key
2. **HKDF Derivation**: Message keys are derived using HKDF
3. **No Reuse**: Message keys are never reused
4. **Ephemeral**: Message keys exist only during encryption/decryption

### Forward Secrecy Properties

- **Past Security**: Past messages cannot be decrypted if current keys are compromised
- **Key Erasure**: Old keys are permanently erased
- **Automatic Rotation**: Keys rotate automatically based on time or events
- **Non-Recoverable**: Rotated keys cannot be recovered

## Constant-Size Traffic Requirements

### Why Constant Size

- **Prevent Correlation**: Variable-size messages allow traffic analysis
- **Metadata Resistance**: Size reveals information about message content
- **Timing Attacks**: Size can be correlated with timing patterns

### Implementation

1. **Fixed Packet Size**: All network packets are exactly 4KB
2. **Message Padding**: Messages are padded to constant size
3. **Cover Traffic**: Dummy packets are sent to mask real traffic
4. **No Size Metadata**: No size information is transmitted

### Properties

- **All Packets Same Size**: Cannot distinguish message types by size
- **Padding**: Random padding prevents pattern analysis
- **Cover Traffic**: Dummy traffic prevents traffic analysis
- **No Correlation**: Size-based correlation is impossible

## Protocol State Machine (Formal Specification)

### Client States

The client state machine has the following states:

1. **Idle**: Client is ready to send or receive
2. **PreparingSend**: Client is preparing to send message
3. **WaitingConsensus**: Message sent, waiting for consensus
4. **MessageAccepted**: Consensus accepted message
5. **MessageRejected**: Consensus rejected message
6. **WaitingReceive**: Client is waiting to receive message
7. **MessageReceived**: Message received and decrypted
8. **RotatingKeys**: Forward secrecy key rotation in progress
9. **Deleting**: Cryptographic deletion in progress

### State Transitions (Formal)

#### Transition: Idle → PreparingSend

**Preconditions:**
- Current state is `Idle`
- Identity is valid (not expired)
- Key derivation is initialized

**Action:**
- Set state to `PreparingSend`

**Postconditions:**
- State is `PreparingSend`
- No message is in flight

#### Transition: PreparingSend → WaitingConsensus

**Preconditions:**
- Current state is `PreparingSend`
- Message encryption succeeded
- ZKP proof generation succeeded
- Protocol message created

**Action:**
- Set state to `WaitingConsensus`
- Store current message
- Submit message to consensus network

**Postconditions:**
- State is `WaitingConsensus`
- Message is submitted to consensus
- ZKP proof is attached to message

#### Transition: WaitingConsensus → MessageAccepted

**Preconditions:**
- Current state is `WaitingConsensus`
- Consensus status is `Accepted`
- Message was validated by consensus

**Action:**
- Set state to `MessageAccepted`
- Clear current message (not stored)

**Postconditions:**
- State is `MessageAccepted`
- Message is not stored
- Operation succeeded

#### Transition: WaitingConsensus → MessageRejected

**Preconditions:**
- Current state is `WaitingConsensus`
- Consensus status is `Rejected`
- Message validation failed

**Action:**
- Set state to `MessageRejected`
- Clear current message

**Postconditions:**
- State is `MessageRejected`
- Message is not stored
- Operation failed

#### Transition: Idle → WaitingReceive

**Preconditions:**
- Current state is `Idle`
- Identity is valid
- Client is ready to receive

**Action:**
- Set state to `WaitingReceive`

**Postconditions:**
- State is `WaitingReceive`

#### Transition: WaitingReceive → MessageReceived

**Preconditions:**
- Current state is `WaitingReceive`
- Message received from network
- Consensus status is `Accepted`
- Message format is valid

**Action:**
- Set state to `MessageReceived`
- Store message temporarily for decryption

**Postconditions:**
- State is `MessageReceived`
- Message is available for decryption

#### Transition: Any → RotatingKeys

**Preconditions:**
- Key rotation is triggered (time-based or event-based)
- Key derivation is initialized

**Action:**
- Set state to `RotatingKeys`
- Rotate session keys
- Advance epoch
- Erase old keys

**Postconditions:**
- State returns to `Idle`
- Old keys are erased
- New keys are active
- Epoch is advanced

#### Transition: Any → Deleting

**Preconditions:**
- Deletion is triggered
- Key derivation is initialized

**Action:**
- Set state to `Deleting`
- Rotate session keys (erases old keys)
- Clear current message

**Postconditions:**
- State returns to `Idle`
- Old keys are erased
- Messages are undecryptable
- Current message is cleared

#### Transition: Any → Idle

**Preconditions:**
- Operation is complete
- OR reset is requested

**Action:**
- Set state to `Idle`
- Clear current message (if any)

**Postconditions:**
- State is `Idle`
- No message in flight

### Consensus States (Formal)

1. **Pending**: Consensus not yet reached
   - **Precondition**: Message received, votes being collected
   - **Postcondition**: Consensus will be reached when sufficient votes collected

2. **Accepted**: Consensus reached, message is valid
   - **Precondition**: (N - f) nodes voted Accept, where N is total nodes, f is fault tolerance
   - **Postcondition**: Message exists (is valid), can be processed

3. **Rejected**: Consensus reached, message is invalid
   - **Precondition**: (N - f) nodes voted Reject OR message format invalid OR ZKP invalid
   - **Postcondition**: Message does not exist (is invalid), cannot be processed

### State Properties

- **Deterministic**: State transitions are deterministic (same inputs → same outputs)
- **Atomic**: Operations are atomic (all or nothing, no partial states)
- **Reversible**: Some states can be reset to Idle (send/receive operations)
- **Irreversible**: Some operations (deletion, key rotation) are irreversible
- **No Storage**: States are ephemeral, not persisted

### Error States

- **InvalidTransition**: Attempted invalid state transition
- **NotInitialized**: Operation attempted before initialization
- **MessageOperationFailed**: Message operation failed (encryption, decryption, etc.)

## Cryptographic Operations

### Encryption

- **Hybrid Encryption**: Post-quantum KEM + classical symmetric encryption
- **Post-Quantum**: Kyber KEM for key exchange
- **Classical**: AES-GCM for symmetric encryption
- **Constant Size**: All encrypted messages are constant size

### Key Derivation

- **Hardware-Rooted**: Keys derived from hardware (TPM/secure enclave)
- **HKDF**: HKDF used for key derivation
- **Unique**: Each message gets unique key
- **Forward Secrecy**: Keys rotate for forward secrecy

### Zero-Knowledge Proofs

- **Abstract Interface**: ZKP system is pluggable
- **Current**: Mock implementation (v1)
- **Future**: Real ZKP system (v1.1+)
- **Mandatory**: All sensitive operations require proofs

## Network Protocol

### Packet Format

- **Constant Size**: All packets are 4KB
- **Type Field**: Packet type (Message, Cover, ConsensusVote, Heartbeat)
- **Payload**: Actual data or padding
- **Padding**: Random padding to constant size

### Routing

- **Anonymous**: No sender/receiver identifiers
- **Consensus Nodes**: Messages routed to consensus nodes
- **No Correlation**: Sender/receiver correlation prevented
- **Mix Network**: Simplified mix network concepts

### Cover Traffic

- **Dummy Packets**: Random packets sent to mask real traffic
- **Regular Intervals**: Cover traffic sent at regular intervals
- **Indistinguishable**: Cover traffic looks identical to real traffic
- **Traffic Analysis Resistance**: Prevents traffic analysis

## Security Properties

### Confidentiality

- Messages are encrypted end-to-end
- Servers cannot read messages
- Networks cannot read messages
- Only intended receiver can decrypt

### Integrity

- Messages cannot be modified
- ZKP proofs ensure correctness
- Consensus validates integrity
- Tampering is detected

### Authenticity

- Messages are authenticated
- ZKP proofs verify sender
- Consensus validates authenticity
- Fake messages are rejected

### Forward Secrecy

- Past messages cannot be decrypted
- Keys are rotated and erased
- Compromise does not affect past
- Keys are ephemeral

### Post-Compromise Security

- System recovers after compromise
- New keys are generated
- Old keys are erased
- Future messages are secure

### Metadata Resistance

- Sender/receiver cannot be correlated
- Constant-size traffic
- Cover traffic
- Anonymous routing

### Cryptographic Deletion

- Deleted messages are unrecoverable
- Keys are erased
- No backup exists
- Deletion is permanent

