# PBEM Attack Resistance Analysis

This document enumerates known attack classes, analyzes how each attack would be attempted, and provides formal arguments for why PBEM resists them.

## Attack Classification

### Attack Categories

1. **Network Attacks**: MITM, Replay, Traffic Analysis
2. **Identity Attacks**: Impersonation, Identity Forgery
3. **Cryptographic Attacks**: Key Compromise, Proof Forgery
4. **Consensus Attacks**: Server Collusion, Byzantine Attacks
5. **Client Attacks**: Malicious Client, Proof Bypass
6. **Metadata Attacks**: Correlation, Timing Analysis

## Attack 1: Man-in-the-Middle (MITM)

### Attacker Capabilities

- **Can Observe**: All network traffic between client and server
- **Can Modify**: Network packets in transit
- **Can Inject**: Fake messages into network
- **Cannot**: Extract keys from TPM, break cryptography, compromise client hardware

### Exploit Path

1. Adversary intercepts message `M` from sender to receiver
2. Adversary modifies `M` to `M'` (tampered message)
3. Adversary forwards `M'` to receiver
4. Adversary attempts to make receiver accept `M'` as valid

### Why PBEM Resists

**Formal Argument**:

```
∀M, M', A: 
  M ≠ M' ∧ M was sent ⟹
  Pr[Verify(M') = true] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **ZKP Verification**: Modified messages have invalid proofs
   - Original message `M` has proof `π_M` bound to `M`
   - Modified message `M'` cannot have valid proof `π_M'` unless adversary knows private inputs
   - Proof verification: `Verify(π_M', M') = false` with overwhelming probability

2. **Consensus Validation**: Multiple nodes verify proofs
   - Even if one node is compromised, others will reject invalid proof
   - BFT consensus requires >2f honest nodes to accept
   - Modified message fails consensus: `Consensus(M') = false`

3. **Cryptographic Integrity**: Encryption provides authentication
   - Modified ciphertext cannot be decrypted correctly
   - Authentication tag verification fails
   - Message format validation fails

**Formal Proof Sketch**:

```
Assume: A modifies M to M' and forwards M' to receiver

Step 1: M' has proof π_M' (either original π_M or forged)
  - If π_M' = π_M: Bound to M, not M', so Verify(π_M, M') = false
  - If π_M' is forged: Requires knowledge of private inputs (key, plaintext)
    But A doesn't have these (TPM assumption), so forgery fails

Step 2: Consensus nodes verify π_M'
  - All honest nodes: Verify(π_M', M') = false
  - Vote: All honest nodes vote Reject
  - Consensus: |Votes_accept| ≤ f < 2f+1, so Consensus(M') = false

Step 3: Receiver checks consensus
  - Consensus(M') = false ⟹ Receiver rejects M'

Conclusion: MITM attack fails with overwhelming probability
```

### Residual Risk

- **None**: MITM is completely prevented by ZKP verification and consensus

## Attack 2: Replay Attacks

### Attacker Capabilities

- **Can Observe**: All network traffic
- **Can Record**: Messages and proofs
- **Can Replay**: Previously observed messages
- **Cannot**: Modify messages, forge proofs, extract keys

### Exploit Path

1. Adversary observes message `M` with proof `π` at time `t₁`
2. Adversary records `(M, π)`
3. Adversary replays `(M, π)` at time `t₂ > t₁`
4. Adversary attempts to make system accept replayed message

### Why PBEM Resists

**Formal Argument**:

```
∀M, π, t₁, t₂: 
  M sent at t₁ ∧ Replay(M, π, t₂) for t₂ > t₁ ⟹
  Pr[Accept(M, π, t₂)] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **Proof Context Binding**: Proofs are bound to specific context
   - Proof `π` is bound to `(ID, epoch, msg_id, t₁)`
   - Replay at `t₂` has different context (different epoch or time)
   - Context mismatch: `Bound(π, context_t₁) ≠ context_t₂`
   - Verification fails: `Verify(π, M, context_t₂) = false`

2. **Epoch-Based Validation**: Epochs prevent replay
   - Each proof includes current epoch
   - Epochs advance over time
   - Replayed proof has stale epoch
   - Epoch validation fails

3. **Message ID Uniqueness**: Message IDs prevent duplicate acceptance
   - Each message has unique ID (hash-based)
   - Consensus tracks seen message IDs
   - Duplicate message IDs are rejected
   - Replay has same message ID, so rejected

**Formal Proof Sketch**:

```
Assume: A replays (M, π) from time t₁ at time t₂ > t₁

Step 1: Proof context binding
  - π is bound to context₁ = (ID, epoch₁, msg_id, t₁)
  - Replay context is context₂ = (ID, epoch₂, msg_id, t₂)
  - If epoch₁ ≠ epoch₂: Context mismatch, Verify(π, M, context₂) = false
  - If epoch₁ = epoch₂: Still different time, context validation fails

Step 2: Message ID uniqueness
  - M has message_id (hash of M)
  - Consensus tracks seen message_ids
  - Replay has same message_id
  - Consensus rejects: "Message ID already seen"

Step 3: Epoch advancement
  - Epochs advance: epoch(t₂) ≥ epoch(t₁)
  - If epoch(t₂) > epoch(t₁): Proof has stale epoch, rejected
  - If epoch(t₂) = epoch(t₁): Time-based validation fails

Conclusion: Replay attack fails with overwhelming probability
```

### Residual Risk

- **None**: Replay is completely prevented by context binding and message ID uniqueness

## Attack 3: Impersonation

### Attacker Capabilities

- **Can Observe**: Network traffic, public identities
- **Can Attempt**: To create messages appearing to be from another identity
- **Cannot**: Extract private keys from TPM, generate valid proofs without keys

### Exploit Path

1. Adversary observes identity `ID_A` (public identifier)
2. Adversary attempts to create message `M` claiming to be from `ID_A`
3. Adversary attempts to generate proof `π` for `M` without `ID_A`'s private key
4. Adversary sends `(M, π)` claiming sender is `ID_A`

### Why PBEM Resists

**Formal Argument**:

```
∀ID_A, A, M: 
  A ≠ Owner(ID_A) ⟹
  Pr[GenerateValidProof(π, M, ID_A) without K_ID_A] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **Hardware-Bound Identities**: Private keys cannot be extracted
   - Identity `ID_A` has private key `K_ID_A` in TPM
   - Adversary cannot extract `K_ID_A` (TPM assumption)
   - Without `K_ID_A`, cannot generate valid proofs

2. **ZKP Proof Requirement**: Proofs require private key knowledge
   - Proof `π` for message `M` requires knowledge of encryption key `K_M`
   - `K_M` is derived from `K_ID_A` (session key)
   - Without `K_ID_A`, cannot derive `K_M`
   - Without `K_M`, cannot generate valid proof `π`

3. **Proof Verification**: Invalid proofs are rejected
   - Adversary's forged proof `π'` will fail verification
   - `Verify(π', M) = false` (with overwhelming probability)
   - Consensus rejects: Invalid proof

4. **Identity Attestation**: Hardware attestation verifies identity
   - Identity generation requires TPM attestation
   - Attestation proves hardware binding
   - Forged identities cannot provide valid attestation

**Formal Proof Sketch**:

```
Assume: A attempts to impersonate ID_A

Step 1: Identity key extraction
  - ID_A has private key K_ID_A in TPM
  - Extract(K_ID_A, TPM) = ⊥ (TPM assumption)
  - A cannot obtain K_ID_A

Step 2: Proof generation requirement
  - To send M as ID_A, need proof π
  - π requires knowledge of K_M (message key)
  - K_M = KDF(K_session, msg_id) where K_session derived from K_ID_A
  - Without K_ID_A, cannot derive K_M
  - Without K_M, cannot generate valid π

Step 3: Proof verification
  - A attempts to forge π' without K_M
  - Verify(π', M) = false (ZKP soundness)
  - Consensus rejects: Invalid proof

Step 4: Identity attestation
  - Valid identity requires TPM attestation
  - A cannot provide valid attestation for ID_A
  - System rejects: Invalid identity

Conclusion: Impersonation fails with overwhelming probability
```

### Residual Risk

- **None**: Impersonation is completely prevented by hardware binding and ZKP requirements

## Attack 4: Metadata Correlation

### Attacker Capabilities

- **Can Observe**: All network traffic globally
- **Can Analyze**: Traffic patterns, timing, volumes
- **Can Correlate**: Traffic flows, communication patterns
- **Cannot**: Decrypt messages, identify senders/receivers from content

### Exploit Path

1. Adversary observes network traffic globally
2. Adversary analyzes traffic patterns (timing, volumes, flows)
3. Adversary attempts to correlate traffic to identify sender/receiver relationships
4. Adversary attempts to link messages to specific users

### Why PBEM Resists

**Formal Argument**:

```
∀M, A: 
  Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A)] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **Constant-Size Traffic**: All packets are identical size
   - `∀p ∈ Packets: |p| = C` (constant)
   - No size-based correlation possible
   - Message content cannot be inferred from size

2. **Cover Traffic Dominance**: Cover traffic statistically hides real traffic
   - `|CoverTraffic(t)| ≥ |RealTraffic(t)|` for all times t
   - Real traffic is hidden in cover traffic
   - Statistical analysis cannot distinguish real from cover

3. **Traffic Shape Immutability**: Traffic patterns are constant
   - `TrafficPattern(t₁, op₁) = TrafficPattern(t₂, op₂)` for all operations
   - Idle and active states emit identical traffic
   - Send, receive, delete operations are indistinguishable

4. **Anonymous Routing**: Routing information doesn't reveal endpoints
   - `Sender(M) ∉ RouteInfo(M) ∧ Receiver(M) ∉ RouteInfo(M)`
   - Multi-hop routing breaks end-to-end correlation
   - Each relay only sees next hop, not final destination

5. **Epoch-Based Scheduling**: Traffic emission is decoupled from events
   - Messages are scheduled, not emitted immediately
   - Traffic rate is constant per epoch
   - Timing doesn't correlate with user activity

**Formal Proof Sketch**:

```
Assume: A observes all network traffic and attempts correlation

Step 1: Size-based correlation
  - All packets: |p| = C (constant)
  - No size variation to analyze
  - Size-based correlation: Pr[CorrelateBySize] = 0

Step 2: Timing-based correlation
  - Traffic rate is constant: Rate(t) = R for all t
  - Traffic patterns are uniform: Pattern(op₁) = Pattern(op₂)
  - Timing doesn't reveal activity: Pr[CorrelateByTiming] ≤ negl(λ)

Step 3: Volume-based correlation
  - Cover traffic dominates: |Cover| ≥ |Real|
  - Real traffic hidden: Pr[DistinguishReal] ≤ negl(λ)
  - Volume analysis fails: Pr[CorrelateByVolume] ≤ negl(λ)

Step 4: Flow-based correlation
  - Multi-hop routing: End-to-end correlation broken
  - Anonymous routing: Sender/Receiver ∉ RouteInfo
  - Flow analysis fails: Pr[CorrelateByFlow] ≤ negl(λ)

Step 5: Statistical analysis
  - Cover traffic is protocol-valid: Indistinguishable from real
  - Traffic patterns are uniform: No gradients
  - Statistical analysis: Pr[Identify] ≤ negl(λ)

Conclusion: Metadata correlation fails with overwhelming probability
```

### Residual Risk

- **Partial**: Advanced traffic analysis with very long observation periods might reveal some patterns
- **Mitigation**: Cover traffic rate, mixing windows, constant traffic patterns
- **Acceptable**: Risk is negligible for practical observation periods

## Attack 5: Server Collusion

### Attacker Capabilities

- **Can Compromise**: Up to f consensus nodes (out of 3f+1)
- **Can Control**: Compromised nodes' behavior
- **Can Attempt**: To fabricate messages, bypass validation, extract information
- **Cannot**: Extract keys from clients, break cryptography, control all nodes

### Exploit Path

1. Adversary compromises f nodes (maximum Byzantine nodes)
2. Compromised nodes attempt to fabricate message `M'` with fake proof `π'`
3. Compromised nodes vote Accept for `M'`
4. Adversary attempts to achieve consensus for `M'`

### Why PBEM Resists

**Formal Argument**:

```
∀M', f_nodes: 
  |f_nodes| ≤ f ∧ 
  Fabricate(f_nodes, M') ⟹
  Consensus(M') = false
```

**Resistance Mechanisms**:

1. **Byzantine Fault Tolerance**: Requires >2f honest votes
   - System has `|N| = 3f+1` nodes
   - Adversary controls at most `f` nodes
   - Honest nodes: `|N_honest| ≥ 2f+1`
   - Consensus requires `>2f` Accept votes
   - Compromised nodes can provide at most `f` votes
   - Honest nodes will reject invalid `M'`: `|Votes_reject| ≥ 2f+1 > 2f`
   - Consensus fails: `Consensus(M') = false`

2. **ZKP Verification**: Invalid proofs are detected by honest nodes
   - Fabricated message `M'` has invalid proof `π'`
   - All honest nodes verify: `Verify(π', M') = false`
   - All honest nodes vote: `Vote(n_honest, M') = Reject`
   - Invalid proof prevents consensus

3. **No Message Storage**: Servers cannot read message content
   - Messages are encrypted
   - Servers don't have decryption keys
   - Even if compromised, servers cannot extract plaintext
   - Collusion cannot reveal message content

4. **Consensus Safety**: BFT guarantees safety with honest majority
   - Safety property: Invalid messages are never accepted
   - Requires `|N_honest| > 2f` (satisfied)
   - Invalid `M'` is rejected by honest majority

**Formal Proof Sketch**:

```
Assume: A compromises f nodes and attempts to fabricate M'

Step 1: Byzantine fault tolerance
  - |N| = 3f+1, |N_byzantine| ≤ f
  - |N_honest| ≥ 2f+1
  - Consensus requires >2f Accept votes

Step 2: Proof verification by honest nodes
  - M' has proof π' (either missing or invalid)
  - All honest nodes: Verify(π', M') = false
  - All honest nodes: Vote(n, M') = Reject
  - Votes_reject ≥ 2f+1

Step 3: Consensus calculation
  - Votes_accept ≤ f (only from compromised nodes)
  - Votes_reject ≥ 2f+1 (from honest nodes)
  - Consensus requires >2f Accept votes
  - f < 2f+1, so Consensus(M') = false

Step 4: Message rejection
  - Consensus(M') = false ⟹ M' is rejected
  - System does not accept M'

Conclusion: Server collusion fails to fabricate messages
```

### Residual Risk

- **None for Message Fabrication**: BFT prevents fabrication
- **Partial for Availability**: f compromised nodes can cause delays but cannot break safety
- **Mitigation**: Monitor node behavior, detect Byzantine nodes, maintain honest majority

## Attack 6: Malicious Client

### Attacker Capabilities

- **Can Control**: Client device and software
- **Can Attempt**: To skip proofs, send invalid messages, bypass security
- **Can Modify**: Client implementation
- **Cannot**: Extract keys from TPM (hardware protection), forge valid proofs without keys

### Exploit Path

1. Adversary modifies client to skip proof generation
2. Adversary attempts to send message `M` without proof `π`
3. Adversary attempts to bypass ZKP enforcement
4. Adversary attempts to make server accept `M` without proof

### Why PBEM Resists

**Formal Argument**:

```
∀op ∈ O: 
  Execute(op) = Success ⟹ 
  ∃π: Verify(π, op) = true
```

**Resistance Mechanisms**:

1. **Mandatory Proof Enforcement**: Server-side verification is mandatory
   - Client can skip proof generation (malicious client)
   - But server always verifies: `Verify(π, M) = true` required
   - No proof or invalid proof: Server rejects
   - Bypass is impossible: Server enforcement is independent of client

2. **Consensus Validation**: Multiple nodes verify independently
   - Even if one node is compromised, others verify
   - All honest nodes verify proof
   - Invalid or missing proof: All honest nodes reject
   - Consensus fails: `Consensus(M) = false`

3. **Proof Binding**: Proofs are cryptographically bound to operations
   - Proof `π` is bound to `(ID, epoch, msg_id, operation)`
   - Cannot reuse proofs across contexts
   - Cannot forge proofs without private key knowledge

4. **Hardware Protection**: Keys remain protected even with malicious client
   - Keys are in TPM, not accessible to client software
   - Malicious client cannot extract keys
   - Without keys, cannot generate valid proofs
   - Invalid proofs are rejected

**Formal Proof Sketch**:

```
Assume: Malicious client attempts to bypass proof requirement

Step 1: Client-side bypass attempt
  - Client skips proof generation: No π generated
  - Client sends M without π (or with invalid π)
  - Client attempts to bypass enforcement

Step 2: Server-side enforcement (mandatory)
  - Server receives M (with or without π)
  - Server verifies: Verify(π, M) required
  - If no π: Verify fails immediately
  - If invalid π: Verify(π, M) = false
  - Server rejects: Operation fails

Step 3: Consensus validation
  - All consensus nodes verify independently
  - All honest nodes: Verify(π, M) = false
  - All honest nodes: Vote(n, M) = Reject
  - Consensus: Consensus(M) = false

Step 4: Key protection
  - Even if client is malicious, keys are in TPM
  - Extract(K, TPM) = ⊥ (hardware protection)
  - Without keys, cannot generate valid π
  - Invalid π is rejected

Conclusion: Malicious client cannot bypass proof requirements
```

### Residual Risk

- **None for Proof Bypass**: Server-side enforcement prevents bypass
- **Partial for Client Behavior**: Malicious client can send invalid messages (but they're rejected)
- **Mitigation**: Server-side validation is mandatory and independent

## Attack 7: Global Passive Adversary (GPA)

### Attacker Capabilities

- **Can Observe**: All network traffic globally
- **Can Record**: All packets, timing, patterns
- **Can Analyze**: Long-term traffic patterns, statistical analysis
- **Cannot**: Modify traffic, compromise nodes, decrypt messages, break cryptography

### Exploit Path

1. Adversary observes all network traffic globally over extended period
2. Adversary records all packets, timing, volumes, patterns
3. Adversary performs statistical analysis to identify:
   - Sender/receiver relationships
   - Communication patterns
   - User activity
   - Message volumes
4. Adversary attempts to correlate and identify users

### Why PBEM Resists

**Formal Argument**:

```
∀M, A_GPA, T: 
  NetworkView(A_GPA, T) = AllTraffic(T) ⟹
  Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A_GPA, T)] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **Constant-Size Traffic**: All packets identical size
   - `∀p: |p| = C` (constant)
   - No size-based analysis possible
   - Message content cannot be inferred

2. **Cover Traffic Dominance**: Real traffic hidden statistically
   - `|CoverTraffic(t)| ≥ |RealTraffic(t)|` for all t
   - Real traffic is minority: `Pr[Real] ≤ 0.5`
   - Statistical hiding: Real messages indistinguishable from cover

3. **Traffic Shape Immutability**: Patterns are constant
   - `TrafficPattern(idle) = TrafficPattern(active)`
   - `TrafficPattern(send) = TrafficPattern(receive) = TrafficPattern(delete)`
   - No operation-specific patterns
   - Timing doesn't reveal activity

4. **Epoch-Constant Rate**: Traffic rate is constant
   - `TrafficRate(epoch) = R` for all epochs
   - Rate doesn't vary with activity
   - Volume analysis fails

5. **Multi-Hop Routing**: End-to-end correlation broken
   - Messages routed through multiple hops
   - Each hop only sees next hop
   - End-to-end flow correlation impossible
   - Timing correlation broken by delays

6. **Mixing Windows**: Batch mixing prevents timing correlation
   - Packets mixed in batches
   - Random ordering within batches
   - Timing correlation within batch impossible

**Formal Proof Sketch**:

```
Assume: GPA observes all traffic over time T and attempts identification

Step 1: Size analysis
  - All packets: |p| = C
  - No size variation
  - Size-based identification: Pr[IdentifyBySize] = 0

Step 2: Timing analysis
  - Traffic rate constant: Rate(t) = R
  - Patterns uniform: Pattern(op) = Pattern(op') for all op, op'
  - Timing doesn't reveal activity: Pr[IdentifyByTiming] ≤ negl(λ)

Step 3: Volume analysis
  - Cover traffic dominates: |Cover| ≥ |Real|
  - Real traffic hidden: Pr[DistinguishReal] ≤ negl(λ)
  - Volume analysis: Pr[IdentifyByVolume] ≤ negl(λ)

Step 4: Flow correlation
  - Multi-hop routing: End-to-end correlation broken
  - Mixing windows: Timing correlation broken
  - Flow analysis: Pr[IdentifyByFlow] ≤ negl(λ)

Step 5: Statistical analysis
  - Cover traffic is protocol-valid: Indistinguishable
  - Traffic patterns uniform: No gradients
  - Long-term analysis: Pr[Identify] ≤ negl(λ)

Conclusion: GPA cannot identify sender/receiver relationships
```

### Residual Risk

- **Minimal**: Advanced statistical analysis over very long periods might reveal weak patterns
- **Mitigation**: High cover traffic rate, constant patterns, mixing
- **Acceptable**: Risk is negligible for practical purposes

## Attack 8: Key Compromise

### Attacker Capabilities

- **Can Compromise**: Current session key `K_session` at time `t`
- **Can Attempt**: To decrypt messages encrypted with `K_session`
- **Cannot**: Extract keys from TPM, recover past keys, break forward secrecy

### Exploit Path

1. Adversary compromises session key `K_session` at time `t`
2. Adversary attempts to decrypt message `M` sent at time `t' < t` (before compromise)
3. Adversary attempts to use `K_session` to derive `K_M` for `M`

### Why PBEM Resists

**Formal Argument**:

```
∀M, K, t, t': 
  M sent at t' < t ∧ Compromise(K, t) ⟹
  Pr[Decrypt(M, K) = M] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **Forward Secrecy**: Old keys are destroyed
   - Key rotation destroys old keys: `Rotate(K_old, t_rotate) ⟹ Destroy(K_old)`
   - Old keys cannot be recovered: `Recover(K_old, t) = ⊥` for `t > t_rotate`
   - Compromised current key cannot decrypt past messages

2. **Unique Per-Message Keys**: Each message uses unique key
   - `K_M = KDF(K_session, msg_id)` where `msg_id` is unique
   - Compromising `K_session` doesn't reveal `K_M` without `msg_id`
   - But even with `K_M`, if `K_M` was rotated, it's destroyed

3. **Key Erasure**: Keys are cryptographically erased
   - `Destroy(K) ⟹ K = ⊥` (key becomes unknown)
   - Destroyed keys cannot be recovered
   - Past message keys are destroyed after rotation

4. **One-Way Key Derivation**: Cannot derive old keys from new
   - `K_new = KDF(K_old, rotation_data)`
   - One-way function: Cannot compute `K_old` from `K_new`
   - Forward secrecy maintained

**Formal Proof Sketch**:

```
Assume: A compromises K_session at time t

Step 1: Key rotation and destruction
  - Keys are rotated periodically
  - Old keys are destroyed: Destroy(K_old) at rotation time
  - Destroyed keys: K_old = ⊥, cannot be recovered

Step 2: Past message keys
  - Message M sent at t' < t used K_M derived from K_session(t')
  - Key rotation at t_rotate (t' < t_rotate < t) destroyed K_session(t')
  - K_M cannot be derived from K_session(t) (compromised key)
  - K_M was destroyed or is unrecoverable

Step 3: One-way key derivation
  - K_session(t) = KDF(K_session(t'), rotation_data)
  - One-way: Cannot compute K_session(t') from K_session(t)
  - Cannot derive K_M from compromised K_session(t)

Step 4: Decryption impossibility
  - To decrypt M, need K_M
  - K_M is destroyed or unrecoverable
  - Decrypt(M, K_session(t)) = ⊥

Conclusion: Key compromise doesn't reveal past messages
```

### Residual Risk

- **None for Past Messages**: Forward secrecy is maintained
- **Partial for Future Messages**: Compromised key can decrypt future messages until rotation
- **Mitigation**: Timely key rotation, key erasure, forward secrecy design

## Attack 9: Identity Forgery

### Attacker Capabilities

- **Can Observe**: Public identities, network traffic
- **Can Attempt**: To create fake identity or forge identity attestation
- **Cannot**: Extract keys from TPM, generate valid TPM attestation

### Exploit Path

1. Adversary attempts to create identity `ID_fake` without TPM
2. Adversary attempts to forge TPM attestation for `ID_fake`
3. Adversary attempts to use `ID_fake` to send messages
4. Adversary attempts to make system accept `ID_fake` as valid

### Why PBEM Resists

**Formal Argument**:

```
∀ID_fake, A: 
  ID_fake not generated by TPM ⟹
  Pr[Accept(ID_fake)] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **TPM Attestation**: Identities require valid TPM attestation
   - Identity generation: `ID ← Gen(TPM, t)` requires TPM
   - TPM provides attestation: `Attest(TPM, ID) = attestation`
   - Forged attestation: `Verify(attestation_fake) = false`
   - System rejects: Invalid attestation

2. **Hardware Binding**: Identities are cryptographically bound to TPM
   - Identity private key `K_ID` is in TPM
   - Cannot extract `K_ID` without TPM
   - Forged identity cannot have valid `K_ID`
   - Without `K_ID`, cannot generate valid proofs

3. **Proof Requirement**: Messages require proofs bound to identity
   - Proof `π` is bound to `(ID, epoch, msg_id)`
   - Forged identity `ID_fake` cannot generate valid `π`
   - Invalid proof: `Verify(π, M) = false`
   - Consensus rejects: Invalid proof

**Formal Proof Sketch**:

```
Assume: A attempts to forge identity ID_fake

Step 1: TPM attestation requirement
  - Valid identity requires: Attest(TPM, ID) = valid
  - A cannot access TPM to generate attestation
  - Forged attestation: Verify(attestation_fake) = false
  - System rejects: Invalid identity

Step 2: Hardware binding
  - Identity requires: K_ID in TPM
  - Extract(K_ID, TPM) = ⊥ (TPM assumption)
  - Forged identity has no valid K_ID
  - Cannot generate valid proofs without K_ID

Step 3: Proof generation
  - To send M as ID_fake, need proof π
  - π requires K_ID (identity key)
  - ID_fake has no valid K_ID
  - Cannot generate valid π

Step 4: Proof verification
  - Invalid or missing π: Verify(π, M) = false
  - Consensus rejects: Invalid proof

Conclusion: Identity forgery fails
```

### Residual Risk

- **None**: Identity forgery is completely prevented by TPM attestation and hardware binding

## Attack 10: Proof Forgery

### Attacker Capabilities

- **Can Observe**: Valid proofs, messages
- **Can Attempt**: To forge proofs without knowledge of private inputs
- **Cannot**: Extract keys from TPM, break ZKP soundness, obtain private inputs

### Exploit Path

1. Adversary observes valid proof `π` for message `M`
2. Adversary attempts to forge proof `π'` for message `M'` without private inputs
3. Adversary attempts to make system accept `π'` as valid

### Why PBEM Resists

**Formal Argument**:

```
∀M', π', A: 
  A doesn't know private inputs for M' ⟹
  Pr[Verify(π', M') = true] ≤ negl(λ)
```

**Resistance Mechanisms**:

1. **ZKP Soundness**: Forged proofs are rejected
   - ZKP system is sound: `Soundness ⟺ Invalid proofs are rejected`
   - Forged proof `π'` without knowledge: `Verify(π', M') = false`
   - Soundness guarantees rejection

2. **Proof Binding**: Proofs are bound to specific context
   - Proof `π` is bound to `(ID, epoch, msg_id, M)`
   - Cannot reuse `π` for different `M'`
   - Context mismatch: `Bound(π, context_M) ≠ context_M'`
   - Verification fails: `Verify(π, M') = false`

3. **Private Input Requirement**: Valid proofs require private inputs
   - Proof generation: `π ← Prove(M, K_M, plaintext)`
   - Requires knowledge of `K_M` and `plaintext`
   - Adversary doesn't have these (TPM assumption, encryption security)
   - Cannot generate valid `π'` without private inputs

4. **Cryptographic Security**: Underlying cryptography is secure
   - Encryption security: Cannot derive `K_M` from `EncMsg`
   - TPM security: Cannot extract keys
   - ZKP security: Cannot forge proofs without knowledge

**Formal Proof Sketch**:

```
Assume: A attempts to forge proof π' for M' without private inputs

Step 1: ZKP soundness
  - ZKP system is sound: Invalid proofs rejected
  - π' is forged without knowledge of private inputs
  - Soundness: Verify(π', M') = false

Step 2: Private input requirement
  - Valid proof requires: Knowledge of (K_M, plaintext)
  - A doesn't have K_M (TPM assumption, encryption security)
  - A doesn't have plaintext (encryption security)
  - Cannot generate valid π' without these

Step 3: Proof binding
  - Even if A reuses observed π, it's bound to original context
  - Bound(π, (ID, epoch, msg_id, M)) ≠ (ID, epoch, msg_id', M')
  - Context mismatch: Verify(π, M') = false

Step 4: Cryptographic security
  - Encryption is secure: Cannot derive K_M from EncMsg
  - TPM is secure: Cannot extract keys
  - ZKP is secure: Cannot forge proofs

Conclusion: Proof forgery fails with overwhelming probability
```

### Residual Risk

- **None**: Proof forgery is completely prevented by ZKP soundness and cryptographic security

## Residual Risks Summary

### Completely Mitigated Attacks

- MITM: Prevented by ZKP verification and consensus
- Replay: Prevented by context binding and message ID uniqueness
- Impersonation: Prevented by hardware binding and ZKP requirements
- Identity Forgery: Prevented by TPM attestation
- Proof Forgery: Prevented by ZKP soundness
- Server Collusion (fabrication): Prevented by BFT consensus

### Partially Mitigated Attacks

- **Metadata Correlation**: Advanced statistical analysis over very long periods might reveal weak patterns
  - **Mitigation**: High cover traffic rate, constant patterns, mixing windows
  - **Risk Level**: Negligible for practical purposes

- **Key Compromise (future messages)**: Compromised key can decrypt future messages until rotation
  - **Mitigation**: Timely key rotation, forward secrecy for past messages
  - **Risk Level**: Acceptable (forward secrecy maintained for past)

- **Global Passive Adversary**: Very advanced analysis might reveal patterns
  - **Mitigation**: Constant traffic, cover traffic dominance, mixing
  - **Risk Level**: Negligible for practical observation periods

### Out of Scope (Non-Goals)

PBEM **does NOT protect against**:

1. **Physical Coercion**: Users forced to reveal plaintext
2. **User Leakage**: Users voluntarily sharing messages
3. **Malware on Client**: Client device completely compromised (beyond TPM)
4. **Side-Channel Attacks**: Timing/power analysis (hardware-dependent, partial mitigation)
5. **Social Engineering**: Users tricked into revealing information
6. **Availability Attacks**: Denial of service (out of scope)
7. **Quantum Attacks (Classical Crypto)**: Future quantum computers breaking classical algorithms (mitigated by post-quantum algorithms)

## Conclusion

PBEM resists all enumerated attack classes through a combination of:
- Cryptographic security (encryption, ZKPs)
- Hardware security (TPM binding)
- Protocol security (consensus, proof-bound execution)
- Network security (constant traffic, cover traffic, anonymous routing)

Residual risks are minimal and acceptable. Attacks that are out of scope are explicitly documented as non-goals.

