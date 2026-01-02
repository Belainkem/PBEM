# PBEM Quick Start Guide

Fast setup instructions to get PBEM running quickly.

## Prerequisites Check

```bash
# Check Rust is installed
rustc --version  # Should show 1.70+

# If not installed:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

## Quick Setup (3 Steps)

### Step 1: Navigate to Project
```bash
cd /Users/infernalheir/Desktop/TriQ
```

### Step 2: Build Project

**For Apple Silicon (M1/M2/M3 Macs):**
```bash
# Install x86_64 Rust toolchain (required for post-quantum crypto)
rustup target add x86_64-apple-darwin
rustup toolchain install stable-x86_64-apple-darwin

# Build with x86_64 toolchain
cargo +stable-x86_64-apple-darwin build --release --target x86_64-apple-darwin
```

**For Intel Macs or Linux:**
```bash
# Build natively
cargo build --release
```

### Step 3: Run Examples

**Terminal 1 - Run Client:**
```bash
# Apple Silicon
cargo +stable-x86_64-apple-darwin run --release --target x86_64-apple-darwin --example simple_client

# Intel/Linux
cargo run --release --example simple_client
```

**Terminal 2 - Run Consensus Node:**
```bash
# Apple Silicon
cargo +stable-x86_64-apple-darwin run --release --target x86_64-apple-darwin --example consensus_node

# Intel/Linux
cargo run --release --example consensus_node
```

## Expected Output

**Client Output:**
```
PBEM Simple Client Example
Sending message: [72, 101, 108, 108, 111, 44, 32, 80, 66, 69, 77, 33]
Message sent, ID: [message_id_bytes]
Identity is valid
```

**Server Output:**
```
PBEM Consensus Node Example
Consensus node created with ID: [node_id]
Node ready (network listener not started in example)
```

## Troubleshooting

### "command not found: cargo"
```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

### AVX2 errors on Apple Silicon
```bash
# Install x86_64 Rust toolchain
rustup target add x86_64-apple-darwin
rustup toolchain install stable-x86_64-apple-darwin

# Build and run with x86_64 toolchain
cargo +stable-x86_64-apple-darwin build --release --target x86_64-apple-darwin
cargo +stable-x86_64-apple-darwin run --release --target x86_64-apple-darwin --example simple_client
```

### Build takes too long
```bash
# Use development build (faster, less optimized)
cargo build
cargo run --example simple_client
```

### Clean rebuild
```bash
cargo clean
cargo build --release
```

## Next Steps

1. Read `SETUP_GUIDE.md` for detailed instructions
2. Read `README.md` for project overview
3. Explore `examples/` directory for more examples

---

**Platform Notes:**
- **Apple Silicon**: Must use `arch -x86_64` prefix for all cargo commands
- **Intel Mac**: Works natively
- **Linux x86_64**: Works natively
- **Linux ARM64**: May need x86_64 emulation or different post-quantum library

