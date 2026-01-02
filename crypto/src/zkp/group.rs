/// Abstract group operations for post-quantum readiness
/// This trait abstracts elliptic curve operations to allow future PQ migration

/// Abstract group element trait
/// Abstracts elliptic curve points or other group elements
pub trait GroupElement: Clone + Send + Sync {
    /// Get the identity element
    fn identity() -> Self;

    /// Add two group elements (group operation)
    fn add(&self, other: &Self) -> Self;

    /// Multiply group element by scalar
    fn mul(&self, scalar: &Self) -> Self;

    /// Check if element is identity
    fn is_identity(&self) -> bool;

    /// Serialize element to bytes
    fn to_bytes(&self) -> Vec<u8>;

    /// Deserialize element from bytes
    fn from_bytes(bytes: &[u8]) -> Result<Self, GroupError>
    where
        Self: Sized;
}

/// Abstract scalar trait
/// Abstracts field elements or other scalar types
pub trait Scalar: Clone + Send + Sync {
    /// Get zero scalar
    fn zero() -> Self;

    /// Get one scalar
    fn one() -> Self;

    /// Add two scalars
    fn add(&self, other: &Self) -> Self;

    /// Multiply two scalars
    fn mul(&self, other: &Self) -> Self;

    /// Serialize scalar to bytes
    fn to_bytes(&self) -> Vec<u8>;

    /// Deserialize scalar from bytes
    fn from_bytes(bytes: &[u8]) -> Result<Self, ScalarError>
    where
        Self: Sized;
}

/// Group generator trait
/// Provides generators for group operations
pub trait GroupGenerator {
    /// Get primary generator
    type Element: GroupElement;
    
    fn primary_generator() -> Self::Element;

    /// Get secondary generator (for Pedersen commitments)
    fn secondary_generator() -> Self::Element;
}

#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    #[error("Invalid group element: {0}")]
    InvalidElement(String),
    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ScalarError {
    #[error("Invalid scalar: {0}")]
    InvalidScalar(String),
    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),
}

/// Assumption requirements for group operations
pub struct GroupAssumptions {
    /// Requires discrete logarithm assumption
    pub requires_dl: bool,
    /// Requires computational Diffie-Hellman
    pub requires_cdh: bool,
    /// Requires decisional Diffie-Hellman
    pub requires_ddh: bool,
}

impl GroupAssumptions {
    /// Get assumptions for discrete logarithm based groups
    pub fn discrete_logarithm() -> Self {
        Self {
            requires_dl: true,
            requires_cdh: true,
            requires_ddh: false,
        }
    }

    /// Get assumptions for post-quantum groups (future)
    pub fn post_quantum() -> Self {
        Self {
            requires_dl: false,
            requires_cdh: false,
            requires_ddh: false,
        }
    }
}

