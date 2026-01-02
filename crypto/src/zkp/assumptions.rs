use crate::zkp::backend::Assumption;

/// Assumption annotation system
/// Documents which operations depend on which cryptographic assumptions

/// Annotate a function with required assumptions
#[macro_export]
macro_rules! requires_assumptions {
    ($($assumption:expr),*) => {
        // In production, this would be used for documentation and static analysis
        // For now, it's a documentation marker
    };
}

/// Document assumptions for proof generation
pub const PROOF_GENERATION_ASSUMPTIONS: &[Assumption] = &[
    Assumption::DiscreteLogarithm,
    Assumption::RandomOracle,
    Assumption::FiatShamir,
];

/// Document assumptions for proof verification
pub const PROOF_VERIFICATION_ASSUMPTIONS: &[Assumption] = &[
    Assumption::DiscreteLogarithm,
    Assumption::RandomOracle,
    Assumption::FiatShamir,
];

/// Get assumptions for a specific operation
pub fn get_assumptions_for_operation(operation: &str) -> Vec<Assumption> {
    match operation {
        "proof_generation" => PROOF_GENERATION_ASSUMPTIONS.to_vec(),
        "proof_verification" => PROOF_VERIFICATION_ASSUMPTIONS.to_vec(),
        _ => vec![],
    }
}

/// Document that an operation requires discrete logarithm assumption
pub fn requires_dl() -> Vec<Assumption> {
    vec![Assumption::DiscreteLogarithm]
}

/// Document that an operation requires random oracle model
pub fn requires_rom() -> Vec<Assumption> {
    vec![Assumption::RandomOracle]
}

/// Document that an operation requires Fiat-Shamir heuristic
pub fn requires_fiat_shamir() -> Vec<Assumption> {
    vec![Assumption::FiatShamir]
}

