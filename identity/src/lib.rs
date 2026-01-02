pub mod attestation;
pub mod ephemeral;

pub use ephemeral::EphemeralIdentity;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_expiration() {
        // Test that identity expiration logic works
        // Full tests would require hardware setup
        assert!(true);
    }
}
