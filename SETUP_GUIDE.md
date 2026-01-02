# PBEM Setup and Installation Guide

Complete step-by-step guide to set up and run PBEM (Private Blockchain-Enabled Messaging).

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Installation Steps](#installation-steps)
3. [Building the Project](#building-the-project)
4. [Running the Application](#running-the-application)
5. [Configuration](#configuration)
6. [Troubleshooting](#troubleshooting)

---

## Prerequisites

### Required Software

1. **Rust Toolchain** (version 1.70 or later)
   - Install from [rustup.rs](https://rustup.rs/)
   - Or run: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`

2. **Cargo** (comes with Rust)
   - Verify installation: `cargo --version`

3. **Git** (for cloning the repository)
   - macOS: `brew install git` or comes pre-installed
   - Linux: `sudo apt-get install git` (Debian/Ubuntu) or `sudo yum install git` (RHEL/CentOS)
   - Windows: Download from [git-scm.com](https://git-scm.com/)

### Optional (for TPM support)

4. **TPM 2.0 Libraries** (optional - software fallback available)
   - **macOS**: Not typically available (uses software fallback)
   - **Linux**: 
     ```bash
     # Ubuntu/Debian
     sudo apt-get install libtss2-dev pkg-config
     
     # RHEL/CentOS/Fedora
     sudo yum install tpm2-tss-devel pkg-config
     ```
   - **Windows**: TPM 2.0 support via Windows SDK

5. **pkg-config** (for TPM on Linux)
   - Usually comes with development tools
   - Verify: `pkg-config --version`

### System Requirements

- **Operating System**: macOS, Linux, or Windows
- **Architecture**: x86_64 (Intel/AMD) or ARM64 (Apple Silicon, ARM servers)
- **RAM**: Minimum 2GB, recommended 4GB+
- **Disk Space**: ~500MB for build artifacts
- **Network**: Internet connection for initial build (dependencies)

---

## Installation Steps

### Step 1: Clone the Repository

```bash
# Navigate to your desired directory
cd ~/Desktop  # or wherever you want the project

# Clone the repository (if you have it in git)
git clone <repository-url> TriQ
cd TriQ

# OR if you already have the project locally, just navigate to it
cd /Users/infernalheir/Desktop/TriQ
```

### Step 2: Verify Rust Installation

```bash
# Check Rust version (should be 1.70+)
rustc --version

# Check Cargo version
cargo --version

# If Rust is not installed, install it:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env  # or restart your terminal
```

### Step 3: Update Rust Toolchain (Recommended)

```bash
# Update to latest stable Rust
rustup update stable

# Set default toolchain
rustup default stable
```

### Step 4: Install Build Dependencies (Linux only)

**For Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install build-essential pkg-config libssl-dev
```

**For RHEL/CentOS/Fedora:**
```bash
sudo yum groupinstall "Development Tools"
sudo yum install openssl-devel pkg-config
```

**For macOS:**
```bash
# Install Xcode Command Line Tools (if not already installed)
xcode-select --install
```

---

## Building the Project

### Step 1: Navigate to Project Directory

```bash
cd /Users/infernalheir/Desktop/TriQ
```

### Step 2: Build the Workspace

**Standard Build (with post-quantum crypto):**
```bash
# Build all crates in the workspace
cargo build --release

# This will:
# - Download all dependencies
# - Compile all workspace members
# - Create optimized release binaries
```

**Development Build (faster, for testing):**
```bash
# Build without optimization (faster compilation)
cargo build

# Or build specific package
cargo build --package pbem-client
cargo build --package pbem-server
```

### Step 3: Verify Build Success

```bash
# Check that binaries were created
ls -la target/release/examples/

# You should see:
# - simple_client
# - consensus_node
```

### Step 4: Handle Build Issues

**IMPORTANT: AVX2 errors on ARM64 (Apple Silicon)**

The `pqcrypto-kyber` library version 0.5.0 has AVX2 optimizations that don't compile on ARM64. **You MUST use one of these workarounds:**

**Option 1: Use x86_64 Rust toolchain (RECOMMENDED for Apple Silicon)**
```bash
# Install x86_64 Rust toolchain
rustup target add x86_64-apple-darwin
rustup toolchain install stable-x86_64-apple-darwin

# Build using x86_64 toolchain
cargo +stable-x86_64-apple-darwin build --release --target x86_64-apple-darwin

# Run examples with x86_64 toolchain
cargo +stable-x86_64-apple-darwin run --release --target x86_64-apple-darwin --example simple_client
```

**Option 2: Disable AVX2 optimizations (may not work with this library version)**
```bash
# Try disabling AVX2 (library may not support this)
RUSTFLAGS="-C target-feature=-avx2" cargo build --release
```

**Option 3: Use Intel Mac or Linux x86_64 system**
- Post-quantum crypto compiles natively on x86_64 systems
- No workarounds needed

**Note:** Post-quantum crypto is **required** for PBEM. The system will not build without it. If you're on Apple Silicon, you must use Option 1 (x86_64 emulation).

**If you encounter TPM errors:**

TPM is optional. The system will automatically use software fallback:
```bash
# Build without TPM (automatic fallback)
cargo build --release --no-default-features
cargo build --release  # TPM is already optional
```

---

## Running the Application

### Step 1: Run a Simple Client Example

```bash
# Run the simple client example
cargo run --release --example simple_client

# Expected output:
# PBEM Simple Client Example
# Sending message: [72, 101, 108, 108, 111, 44, 32, 80, 66, 69, 77, 33]
# Message sent, ID: [message_id_bytes]
# Identity is valid
```

### Step 2: Run a Consensus Node

**Terminal 1 - Node 1:**
```bash
cargo run --release --example consensus_node
```

**Terminal 2 - Node 2:**
```bash
# In a new terminal, you would typically configure different node IDs
# For now, the example uses dummy IDs
```

### Step 3: Run Client and Server Together

**Terminal 1 - Start Consensus Node:**
```bash
cd /Users/infernalheir/Desktop/TriQ
cargo run --release --example consensus_node
```

**Terminal 2 - Run Client:**
```bash
cd /Users/infernalheir/Desktop/TriQ
cargo run --release --example simple_client
```

---

## Configuration

### Environment Variables

```bash
# Set RUST_LOG for debugging (optional)
export RUST_LOG=debug
cargo run --release --example simple_client

# Set RUST_BACKTRACE for error details
export RUST_BACKTRACE=1
cargo run --release --example simple_client
```

### Project Structure

```
TriQ/
├── Cargo.toml              # Workspace configuration
├── crypto/                 # Cryptographic primitives
│   ├── Cargo.toml
│   └── src/
├── identity/               # Ephemeral identity management
├── hardware/               # Hardware abstraction (TPM)
├── protocol/               # Message protocol and consensus
├── network/                # Network layer
├── client/                 # Client implementation
├── server/                 # Consensus node implementation
├── examples/               # Example applications
│   ├── simple_client.rs
│   └── consensus_node.rs
└── target/                 # Build artifacts (created after build)
```

---

## Troubleshooting

### Issue: "command not found: cargo"

**Solution:**
```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env

# Or add to your shell profile
echo 'source $HOME/.cargo/env' >> ~/.zshrc  # for zsh
echo 'source $HOME/.cargo/env' >> ~/.bashrc  # for bash
```

### Issue: "failed to select a version" or dependency errors

**Solution:**
```bash
# Update Cargo registry
cargo update

# Clean and rebuild
cargo clean
cargo build --release
```

### Issue: AVX2 errors on ARM64 (Apple Silicon)

**Solution:**
```bash
# Build with x86_64 emulation
arch -x86_64 cargo build --release

# OR disable AVX2 (if library supports it)
RUSTFLAGS="-C target-feature=-avx2" cargo build --release
```

### Issue: TPM compilation errors

**Solution:**
```bash
# TPM is optional - build without it (automatic fallback)
cargo build --release

# The system will automatically use software fallback if TPM is unavailable
```

### Issue: "Permission denied" errors

**Solution:**
```bash
# Make sure you have write permissions
chmod -R u+w /Users/infernalheir/Desktop/TriQ

# Or build in a directory you own
cd ~/projects
# ... clone/copy project here
```

### Issue: Out of memory during compilation

**Solution:**
```bash
# Build with less parallelism
cargo build --release -j 1

# Or build packages individually
cargo build --release --package pbem-crypto
cargo build --release --package pbem-client
```

### Issue: Network timeouts during dependency download

**Solution:**
```bash
# Use a different registry mirror (if available)
# Or retry the build
cargo build --release

# Check internet connection
ping crates.io
```

---

## Quick Start Commands

```bash
# 1. Navigate to project
cd /Users/infernalheir/Desktop/TriQ

# 2. Build everything
cargo build --release

# 3. Run client example
cargo run --release --example simple_client

# 4. Run server example (in another terminal)
cargo run --release --example consensus_node
```

---

## Next Steps

After successful setup:

1. **Read the Documentation:**
   - `README.md` - Project overview
   - `SECURITY_MODEL.md` - Security model details
   - `PROTOCOL_OVERVIEW.md` - Protocol details

2. **Explore Examples:**
   - `examples/simple_client.rs` - Basic client usage
   - `examples/consensus_node.rs` - Consensus node setup

3. **Development:**
   - Make changes to the code
   - Run tests: `cargo test`
   - Check formatting: `cargo fmt`
   - Lint code: `cargo clippy`

---

## Support

If you encounter issues not covered here:

1. Check the error messages carefully
2. Verify all prerequisites are installed
3. Try a clean rebuild: `cargo clean && cargo build --release`
4. Check Rust version: `rustc --version` (should be 1.70+)
5. Review the troubleshooting section above

---

## Platform-Specific Notes

### macOS (Apple Silicon)

- TPM not available (uses software fallback)
- May need x86_64 emulation for some dependencies
- Xcode Command Line Tools required

### macOS (Intel)

- TPM not typically available
- Should compile natively
- Xcode Command Line Tools required

### Linux

- TPM 2.0 may be available (check with `tpm2_getcap`)
- Install `libtss2-dev` for TPM support
- Uses software fallback if TPM unavailable

### Windows

- TPM 2.0 may be available on modern systems
- Requires Windows SDK for TPM support
- Uses software fallback if TPM unavailable

---

**Last Updated:** 2024
**PBEM Version:** 0.1.0

