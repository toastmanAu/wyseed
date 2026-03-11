# wySeed

**BIP39 seed phrase generator for CKB, ETH, and BTC.**

Generate a 12 or 24-word seed phrase, write it down, and import into any compatible wallet.

## Compatibility

| Chain | Derivation Path | Works with |
|-------|----------------|------------|
| **CKB** | `m/44'/309'/0'/0/i` | Neuron, imToken, JoyID, Portal Wallet |
| **ETH** | `m/44'/60'/0'/0/i` | MetaMask, imToken, Ledger |
| **BTC** | `m/44'/0'/0'/0/i` | imToken, Ledger, most BIP44 wallets |

One seed phrase → all three chains. Write it down once, import anywhere.

## Components

| Component | Language | Target |
|-----------|----------|--------|
| `cli/wyseed.py` | Python 3 | Desktop / Linux / macOS / Windows |
| `c/wyseed.h` + `c/wyseed.c` | C99 | ESP32 / RP2040 / STM32 / bare metal |

## Quick Start (CLI)

```bash
# Generate 12-word phrase + addresses
python3 cli/wyseed.py generate

# Generate 24-word phrase
python3 cli/wyseed.py generate --words 24

# Derive addresses from existing mnemonic
python3 cli/wyseed.py derive word1 word2 ... word12

# Validate a mnemonic
python3 cli/wyseed.py verify word1 word2 ... word12

# Show 5 addresses per chain
python3 cli/wyseed.py generate --count 5

# Testnet addresses
python3 cli/wyseed.py generate --testnet
```

## C Library (Hardware Wallet)

```c
#include "wyseed.h"

// 1. Fill entropy from hardware RNG
uint8_t entropy[16]; // 16 bytes = 12 words
esp_fill_random(entropy, sizeof(entropy)); // ESP32
// or: get_random_bytes(entropy, sizeof(entropy)); // RP2040

// 2. Generate mnemonic
char mnemonic[WYSEED_MNEMONIC_MAX];
wyseed_entropy_to_mnemonic(entropy, sizeof(entropy), mnemonic, sizeof(mnemonic));

// 3. Derive seed
uint8_t seed[64];
wyseed_mnemonic_to_seed(mnemonic, "", seed); // "" = no passphrase

// 4. Derive master key
wyseed_xprv_t master;
wyseed_derive_master(seed, &master);

// 5. Derive CKB address at m/44'/309'/0'/0/0
uint32_t path[] = {0x8000002C, 0x80000135, 0x80000000, 0, 0};
wyseed_xprv_t child;
wyseed_derive_path(&master, path, 5, &child);

char addr[WYSEED_ADDR_MAX];
wyseed_ckb_address(&child, addr, sizeof(addr));
printf("CKB: %s\n", addr);
```

## Security Notes

- **Air-gapped machine recommended** for high-value wallets
- Private keys are never written to disk by the CLI
- The C library never allocates heap memory (stack only)
- Wipe sensitive data after use: `memset(seed, 0, sizeof(seed))`
- BIP39 passphrase supported for additional protection

## BIP39 Standard

wySeed follows the BIP39 spec exactly:
- Entropy → mnemonic via SHA256 checksum
- Mnemonic → seed via PBKDF2-HMAC-SHA512 (2048 rounds)
- Compatible with any BIP39-compliant wallet

## Building the C Library

```bash
# Linux/macOS
gcc -O2 -c c/wyseed.c -o wyseed.o

# ESP32 (PlatformIO)
# Add c/wyseed.c and c/wyseed.h to your src/ directory

# Test
gcc -O2 tests/test_wyseed.c c/wyseed.c -o test_wyseed && ./test_wyseed
```

---

*Part of the [ckb-access](https://github.com/toastmanAu/ckb-access) toolkit.*
