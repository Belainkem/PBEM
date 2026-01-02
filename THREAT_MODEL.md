# PBEM Comprehensive Threat Model

This document provides a comprehensive threat model suitable for external security auditors. It explicitly defines adversaries, their capabilities, attack scenarios, and PBEM's defenses.

## Threat Model Overview

PBEM assumes **all infrastructure is hostile by default**. The system is designed to provide security guarantees even when:
- All servers are compromised
- All network traffic is monitored
- Operating systems are backdoored
- Platform vendors are untrusted

## Adversary Taxonomy

### A1: Passive Network Adversary

**Capabilities**:
- Observe all network traffic
- Record all packets
- Perform traffic analysis
- Correlate communications
- Unlimited storage and computation

**Constraints**:
- Cannot modify traffic
- Cannot compromise servers or clients
- Cannot break cryptography
- Cannot extract keys from hardware

**Attack Goals**:
- Identify sender/receiver relationships
- Determine communication patterns
- Correlate messages to users
- Extract metadata from traffic

**PBEM Defenses**:
- Constant-size traffic (no size-based correlation)
- Cover traffic dominance (statistical hiding)
- Anonymous routing (no endpoint correlation)
- Traffic shape immutability (no timing correlation)
- Epoch-based scheduling (decoupled from events)

**Formal Guarantee**:
```
∀M, A_passive: 
  Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A_passive)] ≤ negl(λ)
```

### A2: Active Network Adversary (MITM)

**Capabilities**:
- All capabilities of A1
- Modify network traffic
- Inject fake messages
- Replay old messages
- Drop or delay packets

**Constraints**:
- Cannot compromise servers or clients
- Cannot break cryptography
- Cannot extract keys from hardware

**Attack Goals**:
- Modify messages in transit
- Inject malicious messages
- Replay messages
- Cause denial of service

**PBEM Defenses**:
- ZKP verification (detects modifications)
- Consensus validation (rejects invalid messages)
- Proof binding (prevents replay)
- Message ID uniqueness (prevents duplicates)

**Formal Guarantee**:
```
∀M, M', A_active: 
  M ≠ M' ∧ M was sent ⟹
  Pr[Verify(M') = true] ≤ negl(λ)
```

### A3: Compromised Server

**Capabilities**:
- Control up to f consensus nodes (out of 3f+1)
- Modify node behavior
- Attempt to fabricate messages
- Attempt to bypass validation
- Observe all messages processed by compromised nodes

**Constraints**:
- Cannot control all nodes (honest majority required)
- Cannot extract keys from clients
- Cannot break cryptography
- Cannot forge valid proofs without keys

**Attack Goals**:
- Fabricate fake messages
- Bypass consensus validation
- Extract message content
- Corrupt consensus state

**PBEM Defenses**:
- Byzantine fault tolerance (requires >2f honest votes)
- ZKP verification (invalid proofs rejected by honest nodes)
- No message storage (servers cannot read plaintext)
- Consensus safety (invalid messages never accepted)

**Formal Guarantee**:
```
∀M', f_nodes: 
  |f_nodes| ≤ f ∧ Fabricate(f_nodes, M') ⟹
  Consensus(M') = false
```

### A4: Malicious Client

**Capabilities**:
- Control client device and software
- Modify client implementation
- Attempt to skip proofs
- Send invalid messages
- Attempt to bypass security

**Constraints**:
- Cannot extract keys from TPM (hardware protection)
- Cannot forge valid proofs without keys
- Cannot break cryptography

**Attack Goals**:
- Bypass proof requirements
- Send messages without proofs
- Forge proofs
- Extract keys

**PBEM Defenses**:
- Server-side proof verification (mandatory, independent of client)
- Consensus validation (multiple nodes verify)
- Hardware key protection (TPM prevents extraction)
- Proof binding (cannot reuse or forge proofs)

**Formal Guarantee**:
```
∀op ∈ O: 
  Execute(op) = Success ⟹ 
  ∃π: Verify(π, op) = true
```

### A5: Global Passive Adversary (GPA)

**Capabilities**:
- Observe all network traffic globally
- Record all packets over extended periods
- Perform advanced statistical analysis
- Correlate traffic across time and space
- Unlimited storage and computation

**Constraints**:
- Cannot modify traffic
- Cannot compromise servers or clients
- Cannot break cryptography
- Cannot decrypt messages

**Attack Goals**:
- Identify sender/receiver relationships
- Determine communication patterns
- Correlate messages to users
- Extract metadata through long-term analysis

**PBEM Defenses**:
- Constant-size traffic (no size variation)
- Cover traffic dominance (real traffic hidden)
- Traffic shape immutability (uniform patterns)
- Multi-hop routing (end-to-end correlation broken)
- Mixing windows (timing correlation prevented)
- Epoch-constant rate (no volume gradients)

**Formal Guarantee**:
```
∀M, A_GPA, T: 
  NetworkView(A_GPA, T) = AllTraffic(T) ⟹
  Pr[Identify(Sender(M), Receiver(M))] ≤ negl(λ)
```

### A6: Key Compromise Adversary

**Capabilities**:
- Compromise current session key at time t
- Attempt to decrypt messages
- Use compromised key for operations

**Constraints**:
- Cannot recover past keys (forward secrecy)
- Cannot extract keys from TPM
- Cannot break cryptography

**Attack Goals**:
- Decrypt past messages
- Decrypt future messages
- Extract all keys
- Break forward secrecy

**PBEM Defenses**:
- Forward secrecy (old keys destroyed)
- Key rotation (timely key updates)
- Key erasure (cryptographic deletion)
- One-way key derivation (cannot derive old from new)

**Formal Guarantee**:
```
∀M, K, t, t': 
  M sent at t' < t ∧ Compromise(K, t) ⟹
  Pr[Decrypt(M, K) = M] ≤ negl(λ)
```

### A7: Identity Forgery Adversary

**Capabilities**:
- Observe public identities
- Attempt to create fake identities
- Attempt to forge TPM attestation
- Attempt to impersonate users

**Constraints**:
- Cannot access TPM
- Cannot extract keys from TPM
- Cannot generate valid TPM attestation
- Cannot break cryptography

**Attack Goals**:
- Forge identities
- Impersonate users
- Create fake attestations
- Bypass identity validation

**PBEM Defenses**:
- TPM attestation requirement (valid attestation needed)
- Hardware binding (identities bound to TPM)
- Proof requirement (cannot generate proofs without keys)
- Identity validation (forged identities rejected)

**Formal Guarantee**:
```
∀ID_fake, A: 
  ID_fake not generated by TPM ⟹
  Pr[Accept(ID_fake)] ≤ negl(λ)
```

## Attack Scenarios

### Scenario 1: Traffic Analysis

**Adversary**: A1 (Passive Network) or A5 (GPA)

**Attack**:
1. Observe network traffic
2. Analyze packet sizes, timing, volumes
3. Correlate traffic patterns
4. Identify sender/receiver relationships

**Defense**:
- Constant-size packets
- Cover traffic dominance
- Uniform traffic patterns
- Anonymous routing

**Success Probability**: `≤ negl(λ)`

### Scenario 2: Message Modification

**Adversary**: A2 (Active Network)

**Attack**:
1. Intercept message M
2. Modify to M'
3. Forward M' to receiver
4. Attempt to make receiver accept M'

**Defense**:
- ZKP verification detects modification
- Consensus rejects invalid proof
- Cryptographic integrity checks

**Success Probability**: `≤ negl(λ)`

### Scenario 3: Message Replay

**Adversary**: A2 (Active Network)

**Attack**:
1. Observe message M with proof π
2. Record (M, π)
3. Replay (M, π) at later time
4. Attempt to make system accept replay

**Defense**:
- Proof context binding (prevents reuse)
- Message ID uniqueness (prevents duplicates)
- Epoch-based validation (stale proofs rejected)

**Success Probability**: `≤ negl(λ)`

### Scenario 4: Server Collusion

**Adversary**: A3 (Compromised Server)

**Attack**:
1. Compromise f nodes
2. Fabricate message M' with fake proof π'
3. Have compromised nodes vote Accept
4. Attempt to achieve consensus for M'

**Defense**:
- BFT requires >2f honest votes
- Honest nodes reject invalid proof
- Consensus fails: `Consensus(M') = false`

**Success Probability**: `0` (if `|N_honest| > 2f`)

### Scenario 5: Proof Bypass

**Adversary**: A4 (Malicious Client)

**Attack**:
1. Modify client to skip proof generation
2. Send message M without proof π
3. Attempt to make server accept M

**Defense**:
- Server-side verification is mandatory
- No proof or invalid proof: Server rejects
- Consensus validation: All nodes verify

**Success Probability**: `0`

### Scenario 6: Key Recovery

**Adversary**: A6 (Key Compromise)

**Attack**:
1. Compromise session key K at time t
2. Attempt to decrypt message M sent at t' < t
3. Attempt to derive past keys

**Defense**:
- Forward secrecy: Old keys destroyed
- Key rotation: Timely updates
- One-way derivation: Cannot derive old from new

**Success Probability**: `≤ negl(λ)`

## Risk Assessment

### Critical Risks (Security Fails if Exploited)

1. **Cryptographic Break**: DLP, hash functions, encryption broken
   - **Probability**: Negligible (well-vetted primitives)
   - **Impact**: Complete system compromise
   - **Mitigation**: Use standard algorithms, monitor advances

2. **TPM Compromise**: Hardware security module backdoored
   - **Probability**: Low (hardware security)
   - **Impact**: Key extraction, identity forgery
   - **Mitigation**: Use certified TPM, physical security

3. **BFT Failure**: Consensus safety or liveness violated
   - **Probability**: Low (if honest majority maintained)
   - **Impact**: Invalid messages accepted or system hangs
   - **Mitigation**: Maintain honest majority, monitor nodes

### Important Risks (Partial Security Impact)

1. **Metadata Correlation**: Advanced traffic analysis over long periods
   - **Probability**: Low (with proper cover traffic)
   - **Impact**: Weak patterns might be revealed
   - **Mitigation**: High cover traffic rate, constant patterns

2. **Key Compromise (Future)**: Compromised key decrypts future messages
   - **Probability**: Medium (if key is compromised)
   - **Impact**: Future messages compromised until rotation
   - **Mitigation**: Timely key rotation, forward secrecy for past

3. **Implementation Bugs**: Security-critical code errors
   - **Probability**: Medium (complexity of implementation)
   - **Impact**: Invariant violations, security failures
   - **Mitigation**: Code review, testing, formal verification

### Acceptable Risks (Out of Scope)

1. **Physical Coercion**: Users forced to reveal plaintext
   - **Probability**: N/A (out of scope)
   - **Impact**: User behavior, not system failure
   - **Mitigation**: Out of scope (user behavior)

2. **Denial of Service**: System unavailable
   - **Probability**: Medium (network attacks)
   - **Impact**: Availability, not security
   - **Mitigation**: Out of scope (availability not guaranteed)

3. **Side-Channel Attacks**: Timing/power analysis
   - **Probability**: Low (hardware-dependent)
   - **Impact**: Partial key leakage (hardware-dependent)
   - **Mitigation**: Constant-time code, hardware protection

## Trust Boundaries

### Trusted Components

1. **TPM/Secure Enclave**: Hardware security modules
   - **Assumption**: Cannot be backdoored
   - **If Violated**: All security fails

2. **Cryptographic Primitives**: Encryption, hashing, ZKPs
   - **Assumption**: Mathematically secure
   - **If Violated**: All security fails

3. **Hardware RNG**: Random number generation
   - **Assumption**: Produces true randomness
   - **If Violated**: Keys may be predictable

### Untrusted Components

1. **Servers**: All servers are potentially malicious
   - **Protection**: BFT consensus, ZKP verification
   - **If Compromised**: Up to f nodes, system still secure

2. **Networks**: All traffic is monitored
   - **Protection**: Encryption, constant traffic, cover traffic
   - **If Monitored**: Metadata resistance maintained

3. **Operating Systems**: OS may be compromised
   - **Protection**: Hardware-bound keys, minimal OS interaction
   - **If Compromised**: Keys remain protected in TPM

4. **Platform Vendors**: Cannot be trusted
   - **Protection**: Hardware security, no vendor access
   - **If Compromised**: TPM still protects keys

## Adversary Capability Matrix

| Adversary | Observe | Modify | Compromise | Break Crypto | Extract Keys |
|-----------|---------|--------|------------|--------------|-------------|
| A1: Passive Network | ✓ | ✗ | ✗ | ✗ | ✗ |
| A2: Active Network | ✓ | ✓ | ✗ | ✗ | ✗ |
| A3: Compromised Server | ✓ | ✓ | ✓ (f nodes) | ✗ | ✗ |
| A4: Malicious Client | ✓ | ✓ | ✓ (client) | ✗ | ✗ |
| A5: Global Passive | ✓ | ✗ | ✗ | ✗ | ✗ |
| A6: Key Compromise | ✓ | ✓ | ✓ (key) | ✗ | ✗ |
| A7: Identity Forgery | ✓ | ✓ | ✗ | ✗ | ✗ |

## Mitigation Strategies

### For Network Adversaries (A1, A2, A5)

- Constant-size traffic
- Cover traffic dominance
- Anonymous routing
- Traffic shape immutability
- Epoch-based scheduling

### For Server Adversaries (A3)

- Byzantine fault tolerance
- ZKP verification
- No message storage
- Consensus safety

### For Client Adversaries (A4)

- Server-side enforcement
- Hardware key protection
- Proof binding
- Consensus validation

### For Key Adversaries (A6)

- Forward secrecy
- Key rotation
- Key erasure
- One-way derivation

### For Identity Adversaries (A7)

- TPM attestation
- Hardware binding
- Proof requirements
- Identity validation

## Conclusion

This threat model explicitly defines all adversaries, their capabilities, attack scenarios, and PBEM's defenses. All security guarantees are stated formally and can be verified. Residual risks are acknowledged and documented.

PBEM is designed to resist all enumerated attack classes through a combination of cryptographic security, hardware security, protocol security, and network security.

