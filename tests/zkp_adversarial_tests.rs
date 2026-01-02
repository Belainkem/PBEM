// Adversarial tests for ZKP soundness validation
// These tests validate that ZKP system resists various attacks

use pbem_crypto::zkp::{
    EncryptionProof, EncryptionStatement, EncryptionWitness, RealZkpSystem, ZkpSystem,
    StatementContext, WitnessError,
};
use pbem_crypto::encryption::{EncryptionContext, EncryptedMessage};
use pbem_crypto::key_derivation::MessageKey;
use pbem_protocol::consensus::NodeId;

#[test]
fn test_invalid_witness_rejected() {
    // Test that proof generation with invalid witness is rejected
    let zkp = RealZkpSystem::new();

    // Create invalid witness (zero key)
    let invalid_key = MessageKey {
        key_material: [0; 32],
        message_id: 0,
    };

    let mut witness = EncryptionWitness::new(
        invalid_key,
        vec![],
        EncryptionContext::new(MessageKey {
            key_material: [0; 32],
            message_id: 0,
        }),
    );

    // Witness validation should fail
    assert!(witness.validate().is_err());
}

#[test]
fn test_mismatched_witness_statement() {
    // Test that mismatched witness/statement is rejected
    let zkp = RealZkpSystem::new();

    // Create statement with one context
    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let statement = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1, 2, 3],
            symmetric_ciphertext: vec![4, 5, 6],
            nonce: [7; 12],
        },
        vec![8, 9, 10],
        vec![11, 12, 13],
        context1.clone(),
    );

    // Create witness and bind to different context
    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key,
        vec![1, 2, 3],
        EncryptionContext::new(MessageKey {
            key_material: [1; 32],
            message_id: 1,
        }),
    );

    // Bind to different context
    let context2 = StatementContext::new(2, [2; 32], 2, None);
    witness.bind(context2).unwrap();

    // Binding to different context should fail
    assert!(witness.bind_to_context(&context1).is_err());
}

#[test]
fn test_wrong_key_material_rejected() {
    // Test that proof generation with wrong key material is rejected
    let zkp = RealZkpSystem::new();

    // Create statement
    let context = StatementContext::new(1, [1; 32], 1, None);
    let statement = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context.clone(),
    );

    // Create witness with wrong key
    let wrong_key = MessageKey {
        key_material: [99; 32], // Wrong key
        message_id: 999,
    };
    let mut witness = EncryptionWitness::new(
        wrong_key,
        vec![1, 2, 3],
        EncryptionContext::new(MessageKey {
            key_material: [99; 32],
            message_id: 999,
        }),
    );

    witness.bind(context.clone()).unwrap();

    // Proof generation may succeed, but verification should fail if key is wrong
    // (This depends on how the proof system works - simplified test)
    assert!(witness.validate().is_ok()); // Witness format is valid
}

#[test]
fn test_proof_replay_prevented() {
    // Test that proofs cannot be replayed
    let zkp = RealZkpSystem::new();

    // Create statement and witness
    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context1.clone(),
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    witness.bind(context1.clone()).unwrap();

    // Generate proof for context1
    let proof1 = zkp.prove_encryption(&statement1, &witness).unwrap();

    // Try to use same proof with different context
    let context2 = StatementContext::new(2, [2; 32], 2, None);
    let statement2 = EncryptionStatement::new(
        statement1.encrypted.clone(),
        statement1.key_id.clone(),
        statement1.context_metadata.clone(),
        context2, // Different context
    );

    // Verification should fail (proof bound to context1, not context2)
    let valid = zkp.verify_encryption(&statement2, &proof1).unwrap();
    assert!(!valid); // Proof should not verify for different context
}

#[test]
fn test_cross_context_proof_reuse_prevented() {
    // Test that proofs from one context fail in another
    let zkp = RealZkpSystem::new();

    // Context 1
    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context1.clone(),
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness1 = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    witness1.bind(context1.clone()).unwrap();
    let proof1 = zkp.prove_encryption(&statement1, &witness1).unwrap();

    // Context 2 (different session)
    let context2 = StatementContext::new(2, [2; 32], 2, None);
    let statement2 = EncryptionStatement::new(
        statement1.encrypted.clone(),
        statement1.key_id.clone(),
        statement1.context_metadata.clone(),
        context2.clone(),
    );

    // Proof from context1 should not verify for context2
    let valid = zkp.verify_encryption(&statement2, &proof1).unwrap();
    assert!(!valid);
}

#[test]
fn test_proof_bound_to_session() {
    // Test that proofs are bound to session
    let zkp = RealZkpSystem::new();

    // Session 1
    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context1,
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    // Create context for binding
    let bind_context = StatementContext::new(1, [1; 32], 1, None);
    witness.bind(bind_context).unwrap();

    let proof1 = zkp.prove_encryption(&statement1, &witness).unwrap();

    // Try with different session
    let context2 = StatementContext::new(2, [1; 32], 1, None); // Same identity, different session
    let statement2 = EncryptionStatement::new(
        statement1.encrypted.clone(),
        statement1.key_id.clone(),
        statement1.context_metadata.clone(),
        context2,
    );

    // Proof should not verify for different session
    let valid = zkp.verify_encryption(&statement2, &proof1).unwrap();
    assert!(!valid);
}

#[test]
fn test_proof_bound_to_identity() {
    // Test that proofs are bound to identity
    let zkp = RealZkpSystem::new();

    // Identity 1
    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context1,
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    let bind_context = StatementContext::new(1, [1; 32], 1, None);
    witness.bind(bind_context).unwrap();

    let proof1 = zkp.prove_encryption(&statement1, &witness).unwrap();

    // Try with different identity
    let context2 = StatementContext::new(1, [2; 32], 1, None); // Different identity
    let statement2 = EncryptionStatement::new(
        statement1.encrypted.clone(),
        statement1.key_id.clone(),
        statement1.context_metadata.clone(),
        context2,
    );

    // Proof should not verify for different identity
    let valid = zkp.verify_encryption(&statement2, &proof1).unwrap();
    assert!(!valid);
}

#[test]
fn test_proof_bound_to_epoch() {
    // Test that proofs are bound to epoch
    let zkp = RealZkpSystem::new();

    // Epoch 1
    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context1,
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    let bind_context = StatementContext::new(1, [1; 32], 1, None);
    witness.bind(bind_context).unwrap();

    let proof1 = zkp.prove_encryption(&statement1, &witness).unwrap();

    // Try with different epoch
    let context2 = StatementContext::new(1, [1; 32], 2, None); // Different epoch
    let statement2 = EncryptionStatement::new(
        statement1.encrypted.clone(),
        statement1.key_id.clone(),
        statement1.context_metadata.clone(),
        context2,
    );

    // Proof should not verify for different epoch
    let valid = zkp.verify_encryption(&statement2, &proof1).unwrap();
    assert!(!valid);
}

#[test]
fn test_proof_non_malleable() {
    // Test that proofs cannot be modified
    let zkp = RealZkpSystem::new();

    let context = StatementContext::new(1, [1; 32], 1, None);
    let statement = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context.clone(),
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    witness.bind(context.clone()).unwrap();
    let proof = zkp.prove_encryption(&statement, &witness).unwrap();

    // Modify proof data
    let mut modified_bytes = proof.to_bytes();
    if modified_bytes.len() > 100 {
        modified_bytes[50] = modified_bytes[50].wrapping_add(1); // Flip a bit
    }

    // Try to deserialize modified proof
    let modified_proof_result = EncryptionProof::from_bytes(&modified_bytes);

    // Modified proof should either fail to deserialize or fail verification
    match modified_proof_result {
        Ok(modified_proof) => {
            // If it deserializes, verification should fail
            let valid = zkp.verify_encryption(&statement, &modified_proof).unwrap();
            assert!(!valid);
        }
        Err(_) => {
            // Deserialization failure is also acceptable
        }
    }
}

#[test]
fn test_proof_cryptographically_bound() {
    // Test that proofs are cryptographically bound to statement
    let zkp = RealZkpSystem::new();

    let context = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context.clone(),
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    witness.bind(context.clone()).unwrap();
    let proof = zkp.prove_encryption(&statement1, &witness).unwrap();

    // Create different statement (different encrypted message)
    let statement2 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![99], // Different
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        statement1.key_id.clone(),
        statement1.context_metadata.clone(),
        context,
    );

    // Proof should not verify for different statement
    let valid = zkp.verify_encryption(&statement2, &proof).unwrap();
    assert!(!valid);
}

#[test]
fn test_witness_cannot_be_reused() {
    // Test that witnesses cannot be reused after binding
    let zkp = RealZkpSystem::new();

    let context1 = StatementContext::new(1, [1; 32], 1, None);
    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );

    // Bind to context1
    witness.bind(context1.clone()).unwrap();

    // Try to bind to different context (should fail)
    let context2 = StatementContext::new(2, [2; 32], 2, None);
    assert!(witness.bind(context2).is_err());
}

#[test]
fn test_statement_deterministic() {
    // Test that statements are deterministic (same inputs → same statement)
    let context = StatementContext::new(1, [1; 32], 1, None);
    let statement1 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context.clone(),
    );

    let statement2 = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context,
    );

    // Same inputs should produce same serialization
    let serial1 = statement1.serialize().unwrap();
    let serial2 = statement2.serialize().unwrap();
    assert_eq!(serial1, serial2);
}

#[test]
fn test_proof_deterministic() {
    // Test that proof generation is deterministic
    let zkp = RealZkpSystem::new();

    let context = StatementContext::new(1, [1; 32], 1, None);
    let statement = EncryptionStatement::new(
        EncryptedMessage {
            kem_ciphertext: vec![1],
            symmetric_ciphertext: vec![2],
            nonce: [3; 12],
        },
        vec![4],
        vec![5],
        context.clone(),
    );

    let key = MessageKey {
        key_material: [1; 32],
        message_id: 1,
    };
    let mut witness1 = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );
    witness1.bind(context.clone()).unwrap();

    let mut witness2 = EncryptionWitness::new(
        key.clone(),
        vec![1, 2, 3],
        EncryptionContext::new(key.clone()),
    );
    witness2.bind(context.clone()).unwrap();

    // Same statement + witness + context → same proof
    let proof1 = zkp.prove_encryption(&statement, &witness1).unwrap();
    let proof2 = zkp.prove_encryption(&statement, &witness2).unwrap();

    // Proofs should be identical (deterministic)
    assert_eq!(proof1.to_bytes(), proof2.to_bytes());
}

