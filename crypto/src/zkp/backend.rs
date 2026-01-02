use crate::zkp::statement::{Statement, StatementContext, StatementType};
use crate::zkp::witness::Witness;
use crate::zkp::envelope::ProofEnvelope;

/// Proof backend abstraction
/// Separates backend implementation from protocol logic
pub trait ProofBackend: Send + Sync {
    /// Generate a proof for a statement with a witness
    /// 
    /// # Arguments
    /// * `statement` - The statement to prove
    /// * `witness` - The witness (private inputs)
    /// 
    /// # Returns
    /// Proof envelope containing the proof
    fn prove(
        &self,
        statement: &dyn Statement,
        witness: &dyn Witness,
    ) -> Result<ProofEnvelope, BackendError>;

    /// Verify a proof for a statement
    /// 
    /// # Arguments
    /// * `statement` - The statement being proven
    /// * `proof` - The proof envelope
    /// 
    /// # Returns
    /// `true` if proof is valid, `false` otherwise
    fn verify(
        &self,
        statement: &dyn Statement,
        proof: &ProofEnvelope,
    ) -> Result<bool, BackendError>;

    /// Get backend name/identifier
    fn name(&self) -> &str;

    /// Get backend version
    fn version(&self) -> u8;

    /// Get required assumptions for this backend
    fn required_assumptions(&self) -> Vec<Assumption>;
}

/// Cryptographic assumptions required by backend
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assumption {
    /// Discrete Logarithm problem is hard
    DiscreteLogarithm,
    /// Random Oracle Model
    RandomOracle,
    /// Fiat-Shamir heuristic
    FiatShamir,
    /// Computational Diffie-Hellman
    ComputationalDH,
    /// Decisional Diffie-Hellman
    DecisionalDH,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("Proof generation failed: {0}")]
    ProofGenerationFailed(String),
    #[error("Proof verification failed: {0}")]
    ProofVerificationFailed(String),
    #[error("Invalid statement: {0}")]
    InvalidStatement(String),
    #[error("Invalid witness: {0}")]
    InvalidWitness(String),
    #[error("Backend error: {0}")]
    BackendError(String),
}

