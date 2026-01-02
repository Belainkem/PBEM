# PBEM Setup Summary

## ✅ Post-Quantum Crypto Status

**Post-quantum crypto is now REQUIRED and enabled by default.**

- ✅ Kyber KEM (Key Encapsulation Mechanism) - Required
- ✅ Dilithium (Digital Signatures) - Required  
- ✅ AES-GCM (Symmetric Encryption) - Required

## 🚀 Quick Start

### For Apple Silicon (M1/M2/M3 Macs)

```bash
# 1. Install x86_64 Rust toolchain (required for post-quantum crypto)
rustup target add x86_64-apple-darwin
rustup toolchain install stable-x86_64-apple-darwin

# 2. Navigate to project
cd /Users/infernalheir/Desktop/TriQ

# 3. Build
cargo +stable-x86_64-apple-darwin build --release --target x86_64-apple-darwin

# 4. Run client
cargo +stable-x86_64-apple-darwin run --release --target x86_64-apple-darwin --example simple_client
```

### For Intel Macs or Linux

```bash
# 1. Navigate to project
cd /Users/infernalheir/Desktop/TriQ

# 2. Build
cargo build --release

# 3. Run client
cargo run --release --example simple_client
```

## 📚 Documentation

- **`QUICK_START.md`** - Fast setup guide
- **`SETUP_GUIDE.md`** - Complete detailed setup instructions
- **`README.md`** - Project overview

## ⚠️ Important Notes

1. **Post-quantum crypto is mandatory** - The system will not build without it
2. **Apple Silicon requires x86_64 toolchain** - Due to AVX2 compatibility issues in pqcrypto-kyber 0.5.0
3. **TPM is optional** - System automatically uses software fallback if TPM unavailable

## 🔧 Troubleshooting

See `SETUP_GUIDE.md` section "Troubleshooting" for detailed solutions.

