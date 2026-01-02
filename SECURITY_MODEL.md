# PBEM Security Model

## Threat Model

PBEM assumes **all infrastructure is hostile by default**:

- **Servers**: All servers are potentially compromised, malicious, or coerced
- **Networks**: All network traffic is monitored, recorded, and analyzed
- **Operating Systems**: OS may be compromised, backdoored, or malicious
- **Applications**: Other applications may be malicious or compromised
- **Platform Vendors**: Platform vendors (Apple, Google, Microsoft) cannot be trusted
- **Hardware Vendors**: Hardware may have backdoors (except TPM/secure enclaves which are assumed secure)

### Adversary Capabilities

The adversary has:

- **Unlimited compute**: Can perform brute force attacks, cryptanalysis
- **Server access**: Can compromise, control, or observe all servers
- **Network visibility**: Can observe, record, and analyze all network traffic
- **Time**: Can perform "record now, decrypt later" attacks
- **Quantum computers**: System must resist future quantum attacks

### What Adversary Cannot Do

The adversary **cannot**:

- Violate mathematical laws (cryptographic hardness assumptions hold)
- Violate physical laws (cannot extract keys from secure hardware without physical access)
- Force users to reveal plaintext (user behavior is out of scope)
- Break cryptographic primitives (assumed secure)

## Trust Assumptions

PBEM operates under **zero trust** model:

### Zero Trust Components

- **No trust in servers**: Servers cannot read messages, fabricate messages, or bypass security
- **No trust in networks**: Networks cannot correlate traffic, identify users, or extract metadata
- **No trust in OS**: OS cannot access keys, read plaintext, or bypass security
- **No trust in applications**: Other applications cannot access PBEM data
- **No trust in platform vendors**: Platform vendors cannot access user data

### Minimal Trust Components

PBEM requires minimal trust in:

- **TPM/Secure Enclaves**: Hardware security modules are assumed secure (cannot be backdoored)
- **Cryptographic Primitives**: Mathematical assumptions hold (discrete log, factoring, etc. are hard)
- **Hardware RNG**: Hardware random number generators produce true randomness

### Trust Boundaries

- **Client Hardware**: TPM/secure enclave is trusted boundary
- **Cryptographic Operations**: Operations within secure hardware are trusted
- **Mathematical Proofs**: ZKPs are trusted if verification passes

## Security Invariants

These invariants **must never be violated**:

### Identity Invariants

1. **No Persistent Identities**: Identities exist only while device is online
2. **Automatic Expiration**: Identities expire after inactivity period
3. **Non-Recoverable Loss**: Expired identities cannot be recovered
4. **Hardware-Bound**: Identities are bound to hardware and cannot be extracted

### Key Invariants

1. **No Persistent Keys**: No cryptographic keys are stored persistently
2. **Hardware-Rooted**: Keys are derived from hardware and cannot be extracted
3. **Forward Secrecy**: Old keys are destroyed and cannot recover past messages
4. **Unique Per Message**: Each message uses a unique key

### Message Invariants

1. **No Stored Messages**: Messages are not stored as durable objects
2. **Consensus-Based Existence**: Messages exist only if consensus validates them
3. **Cryptographic Deletion**: Deleted messages become undecryptable
4. **Constant Size**: All messages are constant size to prevent correlation

### ZKP Invariants

1. **Mandatory Proofs**: All sensitive operations require ZKP proofs
2. **No Bypass**: Proof requirements cannot be bypassed
3. **Verification Gate**: Operations fail if proof verification fails
4. **Correctness Proofs**: Proofs attest to correct execution

### Network Invariants

1. **Constant-Size Traffic**: All network packets are constant size
2. **Cover Traffic**: Cover traffic prevents traffic analysis
3. **Anonymous Routing**: Sender/receiver correlation is prevented
4. **No Metadata**: No metadata is stored or transmitted in plaintext

## Explicit Non-Goals

PBEM **does NOT protect against**:

### Out of Scope

1. **Physical Coercion**: Cannot protect against users being forced to reveal plaintext
2. **User Leakage**: Cannot prevent users from voluntarily sharing messages
3. **Malware on Client**: Cannot protect against malware that compromises the client device
4. **Side-Channel Attacks**: Limited protection against timing/power analysis (hardware-dependent)
5. **Social Engineering**: Cannot prevent users from being tricked
6. **Legacy Device Support**: Does not support insecure legacy devices
7. **Convenience Features**: Does not prioritize UX over security

### What PBEM Does NOT Do

- **Backup/Recovery**: No server-side recovery (by design)
- **Multi-Device Sync**: No identity synchronization across devices
- **Message History**: No persistent message history
- **User-Friendly UX**: Security takes precedence over convenience

## Adversary Model

### Passive Adversary

- Can observe all network traffic
- Can record all messages
- Cannot modify or inject traffic
- Cannot compromise servers or clients

**PBEM Protection**: Encryption, constant-size traffic, cover traffic, anonymous routing

### Active Adversary

- Can modify network traffic
- Can inject fake messages
- Can compromise servers
- Cannot compromise clients (assumed)

**PBEM Protection**: Consensus validation, ZKP verification, message authentication

### Malicious Server

- Server is fully compromised
- Server tries to fabricate messages
- Server tries to bypass security
- Server tries to extract information

**PBEM Protection**: ZKP proofs, consensus validation, no message storage, cryptographic deletion

### Network Adversary

- Can observe all traffic
- Can perform traffic analysis
- Can correlate communications
- Can identify users

**PBEM Protection**: Constant-size packets, cover traffic, anonymous routing, no metadata

## Security Guarantees

### Guaranteed Properties

1. **Message Confidentiality**: Messages are encrypted and cannot be read by servers or networks
2. **Message Integrity**: Messages cannot be modified without detection
3. **Forward Secrecy**: Past messages cannot be decrypted if current keys are compromised
4. **Post-Compromise Security**: System recovers after compromise
5. **Metadata Resistance**: Sender/receiver relationships cannot be determined
6. **Cryptographic Deletion**: Deleted messages become permanently undecryptable
7. **Proof-Bound Execution**: All operations are cryptographically provable

### Not Guaranteed

1. **Availability**: System may be unavailable if servers are down
2. **Performance**: Security takes precedence over speed
3. **Compatibility**: Does not work with insecure devices
4. **Recovery**: Lost identities cannot be recovered

## Violation Consequences

If security invariants are violated:

1. **System becomes insecure**: Security guarantees no longer hold
2. **Messages may be compromised**: Confidentiality or integrity may be lost
3. **Identities may be tracked**: Metadata resistance may be lost
4. **Proofs may be bypassed**: ZKP enforcement may be circumvented

**Therefore, invariants must be rigorously enforced and tested.**

## Assumptions

### Cryptographic Assumptions

- Discrete logarithm problem is hard
- Factoring is hard
- Post-quantum algorithms are secure
- Hash functions are collision-resistant
- ZKP systems are sound and complete

### Hardware Assumptions

- TPM 2.0 is secure and cannot be backdoored
- Secure enclaves (Intel SGX, ARM TrustZone, Apple Secure Enclave) are secure
- Hardware RNG produces true randomness
- Keys cannot be extracted from secure hardware

### Network Assumptions

- Network may be monitored but cannot be completely blocked
- Some network connectivity is available
- Consensus nodes can communicate

## Security Analysis

PBEM security is based on:

1. **Cryptographic Hardness**: Assumes mathematical problems are hard
2. **Hardware Security**: Assumes TPM/secure enclaves are secure
3. **Zero-Knowledge Proofs**: Assumes ZKP systems are sound
4. **Consensus Security**: Assumes BFT consensus is secure
5. **Protocol Correctness**: Assumes protocol is implemented correctly

If any assumption fails, security guarantees may be compromised.

