# Proof-Bound Ephemeral Messaging (PBEM)

A next-generation secure messaging system that assumes all servers, networks, operating systems, and applications are hostile by default.

## Security Model

PBEM implements a security model that exceeds the guarantees of Signal, WhatsApp, iMessage, and other modern messaging systems:

- **No persistent message storage** - Messages exist only through cryptographic consensus
- **Hardware-rooted ephemeral identities** - No phone numbers, emails, or permanent accounts
- **Zero-knowledge proof verification** - All operations are cryptographically provable
- **Cryptographic deletion** - Messages become undecryptable when keys expire
- **Metadata resistance** - Constant-size traffic with cover traffic
- **Client integrity enforcement** - Modified or jailbroken clients cannot participate

## Architecture

The system is built as a modular Rust workspace:

- `hardware/` - Hardware abstraction layer (TPM 2.0, secure enclaves)
- `identity/` - Ephemeral identity management
- `crypto/` - Cryptographic primitives and ZKP interface
- `protocol/` - Message protocol and consensus
- `network/` - Network layer with metadata resistance
- `client/` - Client implementation
- `server/` - Consensus node implementation

## Building

```bash
cargo build --release
```

## Running Examples

```bash
# Run a simple client example
cargo run --example simple_client

# Run a consensus node
cargo run --example consensus_node
```

## Security Considerations

This is a v1 prototype. For production use:

1. Implement concrete ZKP system (e.g., PLONK)
2. Expand consensus to larger networks
3. Add more sophisticated routing (mix networks)
4. Formal protocol specification
5. Security audit and formal verification

## License

MIT OR Apache-2.0

