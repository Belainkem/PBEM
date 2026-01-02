# Post-Quantum ZKP Migration Guide

## Overview

This document describes the structural preparation for migrating PBEM's ZKP system to post-quantum primitives. **No PQ algorithms are implemented yet** - this is structure only.

## Current Architecture

The current ZKP system uses:
- **Group**: Curve25519 (Edwards curve)
- **Assumptions**: Discrete Logarithm, Random Oracle Model, Fiat-Shamir
- **Backend**: RealZkpSystem (Pedersen commitments + Schnorr proofs)

## Migration Path

### Step 1: Abstract Group Operations

The `GroupElement` and `Scalar` traits abstract group operations, allowing:
- Current: Curve25519 implementation
- Future: Lattice-based groups (e.g., for lattice ZKP)
- Future: Hash-based groups (e.g., for hash-based ZKP)

### Step 2: Backend Swappability

The `ProofBackend` trait allows swapping backends:
- Current: `RealZkpBackend` (DL-based)
- Future: `LatticeZkpBackend` (lattice-based)
- Future: `HashZkpBackend` (hash-based)

### Step 3: Assumption Tracking

All operations are annotated with required assumptions:
- Current: Discrete Logarithm, ROM, Fiat-Shamir
- Future: Lattice assumptions (LWE, SIS)
- Future: Hash function assumptions

## Future PQ Backend Structure

### Lattice-Based ZKP (Future)

```rust
// Structure only - not implemented
pub struct LatticeZkpBackend {
    // Lattice parameters
    // Would use lattice operations instead of elliptic curves
}

impl ProofBackend for LatticeZkpBackend {
    // Would implement lattice-based proofs
    // Assumptions: LWE, SIS (not DL)
}
```

### Hash-Based ZKP (Future)

```rust
// Structure only - not implemented
pub struct HashZkpBackend {
    // Hash function parameters
    // Would use hash functions instead of elliptic curves
}

impl ProofBackend for HashZkpBackend {
    // Would implement hash-based proofs
    // Assumptions: Hash function security (not DL)
}
```

## Migration Requirements

1. **No Protocol Changes**: Protocol logic must remain unchanged
2. **Backend Swap Only**: Only backend implementation changes
3. **Assumption Update**: Assumption annotations updated
4. **Testing**: All tests must pass with new backend

## Current Status

- ✅ Group operations abstracted (traits defined)
- ✅ Backend abstraction in place
- ✅ Assumption annotation system ready
- ✅ Backend registry for swappability
- ❌ PQ algorithms not implemented (by design)

## Notes

- This is **structural preparation only**
- No PQ algorithms are implemented
- Migration can happen in future without protocol changes
- All assumptions are explicitly documented

