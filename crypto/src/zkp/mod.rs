pub mod traits;
pub mod mock;
pub mod real;
pub mod statement;
pub mod witness;
pub mod backend;
pub mod assumptions;
pub mod envelope;
pub mod group;
pub mod backend_registry;

pub use traits::*;
pub use mock::MockZkpSystem;
pub use real::RealZkpSystem;
pub use statement::{Statement, StatementContext, StatementType, StatementError};
pub use witness::{Witness, WitnessType, WitnessError};
pub use backend::{ProofBackend, Assumption, BackendError};
pub use envelope::{ProofEnvelope, ProofType, EnvelopeError};
pub use group::{GroupElement, Scalar, GroupGenerator, GroupAssumptions, GroupError, ScalarError};
pub use backend_registry::{BackendRegistry, BackendFactory};

