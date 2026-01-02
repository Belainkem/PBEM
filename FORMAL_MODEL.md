# PBEM Formal Security Model

This document provides a formal mathematical specification of PBEM's security model, system entities, trust boundaries, adversary capabilities, and security goals. All definitions use standard cryptographic notation and formal logic.

## Notation

- `K`, `K'` - Cryptographic keys
- `M`, `M'` - Messages (plaintext)
- `EncMsg` - Encrypted messages
- `ID`, `ID'` - Ephemeral identities
- `π`, `π'` - Zero-knowledge proofs
- `N` - Set of consensus nodes
- `n`, `n'` - Individual nodes
- `t`, `t'` - Timestamps
- `epoch`, `epoch'` - Epoch numbers
- `λ` - Security parameter
- `negl(λ)` - Negligible function in security parameter
- `Pr[E]` - Probability of event E
- `⟺` - If and only if (logical equivalence)
- `⟹` - Implies (logical implication)
- `∀` - For all (universal quantifier)
- `∃` - There exists (existential quantifier)
- `¬` - Logical negation
- `∈` - Element of (set membership)
- `|S|` - Cardinality of set S
- `⊥` - Bottom/error value

## System Entities

### Entity Sets

- **Identities**: `I = {ID₁, ID₂, ..., IDₙ}` - Set of all possible ephemeral identities
- **Keys**: `K = {K₁, K₂, ..., Kₘ}` - Set of all cryptographic keys
- **Messages**: `M = {M₁, M₂, ..., Mₖ}` - Set of all messages
- **Nodes**: `N = {n₁, n₂, ..., nₗ}` - Set of consensus nodes (|N| = 3f+1)
- **Operations**: `O = {Send, Receive, Delete, Rotate}` - Set of protocol operations
- **Proofs**: `Π = {π₁, π₂, ..., πₚ}` - Set of all zero-knowledge proofs

### Entity States

- **Identity State**: `State(ID, t) ∈ {Active, Expired, Lost}`
- **Key State**: `State(K, t) ∈ {Active, Destroyed, ⊥}`
- **Message State**: `State(M, t) ∈ {Created, Sent, Accepted, Deleted}`
- **Node State**: `State(n, t) ∈ {Honest, Byzantine}` where Byzantine nodes ≤ f

## Trust Boundaries

### Trust Boundary Definition

A trust boundary `TB` is a set of entities that share a common trust assumption:

```
TB_TPM = {TPM, SecureEnclave}  // Hardware security modules
TB_Crypto = {Encrypt, Decrypt, KDF, ZKP}  // Cryptographic operations
TB_Client = {Client, Identity, Keys}  // Client-side trusted components
```

### Trust Boundary Properties

- **Hardware Boundary**: `∀K ∈ TB_TPM: Extract(K) = ⊥` (keys cannot be extracted)
- **Cryptographic Boundary**: `∀op ∈ TB_Crypto: Correct(op) = true` (operations are correct)
- **Client Boundary**: `∀ID ∈ TB_Client: Bound(ID, TPM) = true` (identities bound to hardware)

### Trust Boundary Violations

If a trust boundary is violated:
- `Violate(TB) ⟹ ∀E ∈ TB: Trust(E) = false`
- System security properties no longer hold
- All dependent operations become insecure

## Adversary Capabilities

### Adversary Model

The adversary `A` is a polynomial-time probabilistic algorithm with the following capabilities:

### Observational Capabilities

- **Network Observation**: `Observe(A, Network) = {p₁, p₂, ..., pₙ}` where `pᵢ` are network packets
- **Traffic Analysis**: `Analyze(A, Traffic) = Patterns(Traffic)`
- **Message Recording**: `Record(A, M) = EncMsg` (can record encrypted messages)

### Modification Capabilities

- **Traffic Modification**: `Modify(A, p) = p'` (can modify network packets)
- **Message Injection**: `Inject(A, M') = M'` (can inject fake messages)
- **Server Compromise**: `Compromise(A, n) ⟹ State(n) = Byzantine` (can compromise up to f nodes)

### Computational Capabilities

- **Polynomial Time**: `Time(A) ≤ poly(λ)`
- **Quantum Future**: `Quantum(A, t_future) = true` (future quantum capability)
- **Unlimited Storage**: `Storage(A) = ∞` (can store all observed traffic)

### Adversary Constraints

The adversary **cannot**:

- **Break Cryptography**: `∀K: Pr[Break(K)] = negl(λ)`
- **Extract Hardware Keys**: `Extract(A, TPM) = ⊥`
- **Violate Mathematical Laws**: `∀P: Hard(P) ⟹ Solve(A, P) = ⊥`
- **Force User Behavior**: `Force(A, User) = ⊥` (user behavior out of scope)

## Security Goals

### Confidentiality

**Definition**: Messages remain secret from all parties except intended sender/receiver.

```
Confidentiality(M, A) ⟺ 
  A ≠ Sender(M) ∧ A ≠ Receiver(M) ⟹ 
  Pr[Decrypt(A, EncMsg, K_A) = M] = negl(λ)
```

**Formal Statement**: For all messages M and adversaries A, if A is neither the sender nor receiver of M, then the probability that A can decrypt M is negligible in the security parameter.

### Integrity

**Definition**: Messages cannot be modified without detection.

```
Integrity(M, M') ⟺ 
  M ≠ M' ⟹ 
  Pr[Verify(M') = true | M was sent] = negl(λ)
```

**Formal Statement**: For all distinct messages M and M', if M was sent, then the probability that M' is accepted as valid is negligible.

### Forward Secrecy

**Definition**: Compromise of current keys does not reveal past messages.

```
ForwardSecrecy(M, K, t) ⟺ 
  Compromise(K, t) ⟹ 
  Pr[Decrypt(M, K) | M sent at t' < t] = negl(λ)
```

**Formal Statement**: If key K is compromised at time t, then the probability of decrypting any message M sent before t using K is negligible.

### Metadata Resistance

**Definition**: Sender/receiver relationships cannot be determined from network traffic.

```
MetadataResistance(M, A) ⟺ 
  Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A)] = negl(λ)
```

**Formal Statement**: For all messages M and adversaries A, the probability that A can identify the sender and receiver of M given only network observations is negligible.

### Proof-Bound Execution

**Definition**: All sensitive operations require valid zero-knowledge proofs.

```
ProofBound(op) ⟺ 
  ∀op ∈ O: Execute(op) ⟹ ∃π: Verify(π, op) = true
```

**Formal Statement**: For all operations op, if op is executed, then there exists a proof π such that verification of π for op succeeds.

### Consensus-Based Existence

**Definition**: Messages exist only if validated by Byzantine fault-tolerant consensus.

```
ConsensusBased(M) ⟺ 
  Exists(M) ⟺ Consensus(M) ∧ Valid(M) ∧ ¬Stored(M)
```

**Formal Statement**: A message M exists if and only if it achieves consensus, is valid, and is not stored persistently.

## System Invariants

### Identity Invariants

1. **No Persistent Identities**:
   ```
   ∀ID, t: State(ID, t) = Active ⟹ t < ExpirationTime(ID)
   ```

2. **Automatic Expiration**:
   ```
   ∀ID, t: t - LastActivity(ID) > T_max ⟹ State(ID, t) = Expired
   ```

3. **Non-Recoverable Loss**:
   ```
   ∀ID, t: State(ID, t) = Expired ⟹ 
     ∀t' > t: State(ID, t') ≠ Active ∧ ¬∃K: Recover(ID, K)
   ```

4. **Hardware Binding**:
   ```
   ∀ID: ∃TPM: Bound(ID, TPM) = true ∧ Extract(ID, TPM) = ⊥
   ```

### Key Invariants

1. **No Persistent Keys**:
   ```
   ∀K, t: State(K, t) = Active ⟹ K ∉ PersistentStorage
   ```

2. **Hardware Rooting**:
   ```
   ∀K: ∃TPM, ID: K = Derive(TPM, ID) ∧ Extract(K, TPM) = ⊥
   ```

3. **Forward Secrecy**:
   ```
   ∀K, t: Rotate(K, t) ⟹ State(K, t') = Destroyed for all t' > t
   ```

4. **Unique Per Message**:
   ```
   ∀M₁, M₂: M₁ ≠ M₂ ⟹ K_M₁ ≠ K_M₂
   ```

### Message Invariants

1. **No Stored Messages**:
   ```
   ∀M: Exists(M) ⟹ M ∉ PersistentStorage
   ```

2. **Consensus Requirement**:
   ```
   ∀M: Exists(M) ⟹ Consensus(M) = true
   ```

3. **Cryptographic Deletion**:
   ```
   ∀M, t: Delete(M, t) ⟹ 
     ∃K_M: State(K_M, t') = Destroyed for all t' > t ∧ 
     ∀t' > t: Decrypt(EncMsg, K) = ⊥ for all K
   ```

4. **Constant Size**:
   ```
   ∀M: |M| = C where C is constant
   ```

### ZKP Invariants

1. **Mandatory Proofs**:
   ```
   ∀op ∈ O: Execute(op) ⟹ ∃π: Verify(π, op) = true
   ```

2. **No Bypass**:
   ```
   ∀op ∈ O: ¬∃π: Verify(π, op) = true ⟹ Execute(op) = ⊥
   ```

3. **Verification Gate**:
   ```
   ∀op ∈ O, π: Verify(π, op) = false ⟹ Reject(op)
   ```

4. **Correctness Proofs**:
   ```
   ∀π, op: Verify(π, op) = true ⟹ Correct(op) = true
   ```

### Network Invariants

1. **Constant-Size Traffic**:
   ```
   ∀p ∈ Packets: |p| = C where C is constant
   ```

2. **Cover Traffic**:
   ```
   ∀t: |CoverTraffic(t)| ≥ |RealTraffic(t)|
   ```

3. **Anonymous Routing**:
   ```
   ∀M: Route(M) ⟹ 
     Sender(M) ∉ RouteInfo(M) ∧ Receiver(M) ∉ RouteInfo(M)
   ```

4. **No Metadata**:
   ```
   ∀M: Metadata(M) = ∅ (empty set)
   ```

## Security Semantics

### Confidentiality Semantics

**Property**: Message confidentiality against polynomial-time adversaries.

```
∀M, A, t: 
  A ≠ Sender(M) ∧ A ≠ Receiver(M) ∧ Time(A) ≤ poly(λ) ⟹
  Pr[Decrypt(A, EncMsg(M), K_A) = M] ≤ negl(λ)
```

**Interpretation**: For any message M, adversary A (who is not sender or receiver), and time t, if A runs in polynomial time, then the probability that A can decrypt M is negligible.

### Integrity Semantics

**Property**: Message integrity against modification attacks.

```
∀M, M', t: 
  M ≠ M' ∧ M was sent at t ⟹
  Pr[Verify(M', t') = true for t' > t] ≤ negl(λ)
```

**Interpretation**: For any distinct messages M and M', if M was sent at time t, then the probability that M' is accepted as valid at any later time is negligible.

### Forward Secrecy Semantics

**Property**: Past messages remain secret after key compromise.

```
∀M, K, t, t': 
  M sent at t' < t ∧ Compromise(K, t) ⟹
  Pr[Decrypt(M, K) = M] ≤ negl(λ)
```

**Interpretation**: For any message M sent before time t, if key K is compromised at time t, then the probability of decrypting M using K is negligible.

### Metadata Resistance Semantics

**Property**: Sender/receiver anonymity against network analysis.

```
∀M, A, t: 
  NetworkView(A, t) = {p₁, ..., pₙ} ⟹
  Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A, t)] ≤ negl(λ)
```

**Interpretation**: For any message M and adversary A observing network traffic, the probability that A can identify the sender and receiver of M is negligible.

## Adversary Capability Formalization

### Passive Adversary

**Capabilities**:
- `Observe(A_passive, Network) = Traffic`
- `Modify(A_passive, p) = ⊥` (cannot modify)
- `Compromise(A_passive, n) = false` (cannot compromise)

**Constraints**:
```
∀p: Modify(A_passive, p) = ⊥
∀n: Compromise(A_passive, n) = false
```

### Active Adversary

**Capabilities**:
- `Observe(A_active, Network) = Traffic`
- `Modify(A_active, p) = p'` (can modify)
- `Inject(A_active, M) = M'` (can inject)
- `Compromise(A_active, n) = true` for up to f nodes

**Constraints**:
```
|{n ∈ N: Compromise(A_active, n) = true}| ≤ f
```

### Global Passive Adversary (GPA)

**Capabilities**:
- `Observe(A_GPA, GlobalNetwork) = AllTraffic`
- `Analyze(A_GPA, Traffic) = FullAnalysis`
- `Correlate(A_GPA, Traffic) = Patterns`

**Constraints**:
```
∀M: Pr[Correlate(A_GPA, M) = (Sender, Receiver)] ≤ negl(λ)
```

### Malicious Server

**Capabilities**:
- `Compromise(A_server, n) = true` for server node n
- `Fabricate(A_server, M) = M'` (can create fake messages)
- `Bypass(A_server, Security) = attempt` (can attempt to bypass)

**Constraints**:
```
∀M': Fabricate(A_server, M') ⟹ 
  Consensus(M') = false ∨ VerifyZKP(M') = false
```

## Trust Assumptions

### Cryptographic Assumptions

1. **Discrete Logarithm Hardness**:
   ```
   DLP_hard ⟺ ∀G, g, h: Pr[Solve_DLP(g, h) = x] ≤ negl(λ)
   ```

2. **Random Oracle Model**:
   ```
   ROM ⟺ H: {0,1}* → {0,1}^λ is random oracle
   ```

3. **Fiat-Shamir Heuristic**:
   ```
   FiatShamir ⟺ Challenge = H(Commitment, Statement)
   ```

### Hardware Assumptions

1. **TPM Security**:
   ```
   TPM_secure ⟺ ∀K: Extract(K, TPM) = ⊥
   ```

2. **RNG Security**:
   ```
   RNG_secure ⟺ ∀r: r ← RNG() ⟹ r is truly random
   ```

### Network Assumptions

1. **Network Availability**:
   ```
   Network_available ⟺ ∃path: Client ↔ Server
   ```

2. **Consensus Possibility**:
   ```
   Consensus_possible ⟺ |N_honest| > 2f
   ```

## Security Property Composition

### Composition of Properties

PBEM security is the composition of all security properties:

```
PBEM_Secure ⟺ 
  Confidentiality ∧ 
  Integrity ∧ 
  ForwardSecrecy ∧ 
  MetadataResistance ∧
  ProofBound ∧
  ConsensusBased
```

### Property Dependencies

- **Confidentiality** depends on: Encryption security, Key secrecy, ZKP soundness
- **Integrity** depends on: ZKP verification, Consensus validation
- **Forward Secrecy** depends on: Key rotation, Key erasure
- **Metadata Resistance** depends on: Constant-size traffic, Cover traffic, Anonymous routing

## Formal Security Guarantees

### Guarantee 1: Message Confidentiality

```
∀M, A, t: 
  A ≠ Sender(M) ∧ A ≠ Receiver(M) ⟹
  Pr[Decrypt(A, EncMsg(M), K_A) = M] ≤ negl(λ)
```

**Holds if**: Encryption is IND-CCA2 secure, keys are secret, ZKPs are sound.

### Guarantee 2: Message Integrity

```
∀M, M', t: 
  M ≠ M' ∧ M was sent ⟹
  Pr[Verify(M') = true] ≤ negl(λ)
```

**Holds if**: ZKP verification is sound, consensus is Byzantine fault-tolerant.

### Guarantee 3: Forward Secrecy

```
∀M, K, t, t': 
  M sent at t' < t ∧ Compromise(K, t) ⟹
  Pr[Decrypt(M, K) = M] ≤ negl(λ)
```

**Holds if**: Key rotation is timely, old keys are erased, key derivation is one-way.

### Guarantee 4: Metadata Resistance

```
∀M, A: 
  Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A)] ≤ negl(λ)
```

**Holds if**: Traffic is constant-size, cover traffic dominates, routing is anonymous.

## Violation Conditions

### Confidentiality Violation

```
Violate(Confidentiality) ⟺ 
  ∃M, A: A ≠ Sender(M) ∧ A ≠ Receiver(M) ∧
  Pr[Decrypt(A, EncMsg(M), K_A) = M] > negl(λ)
```

### Integrity Violation

```
Violate(Integrity) ⟺ 
  ∃M, M': M ≠ M' ∧ M was sent ∧
  Pr[Verify(M') = true] > negl(λ)
```

### Forward Secrecy Violation

```
Violate(ForwardSecrecy) ⟺ 
  ∃M, K, t, t': M sent at t' < t ∧ Compromise(K, t) ∧
  Pr[Decrypt(M, K) = M] > negl(λ)
```

### Metadata Resistance Violation

```
Violate(MetadataResistance) ⟺ 
  ∃M, A: Pr[Identify(Sender(M), Receiver(M)) | NetworkView(A)] > negl(λ)
```

## Conclusion

This formal model provides a mathematical foundation for analyzing PBEM's security properties. All security guarantees are stated formally and can be verified against the implementation. The model makes explicit all assumptions, trust boundaries, and adversary capabilities, enabling rigorous security analysis.

