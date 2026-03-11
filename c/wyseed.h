/**
 * wySeed — BIP39/BIP32 seed phrase library for embedded systems
 * Pure C, zero external dependencies, C99 compatible
 * 
 * Targets: ESP32, ESP32-S3, RP2040, STM32, generic bare-metal
 * 
 * Implements:
 *   - SHA256, SHA512 (FIPS 180-4)
 *   - HMAC-SHA512
 *   - PBKDF2-HMAC-SHA512 (BIP39 seed derivation)
 *   - secp256k1 scalar + point arithmetic (BIP32)
 *   - RIPEMD160 (BTC addresses)
 *   - blake2b-256 (CKB addresses)
 *   - Base58Check encoding (BTC)
 *   - Bech32m encoding (CKB)
 *   - BIP39 mnemonic generation + validation
 *   - BIP32 HD key derivation
 *
 * Usage:
 *   uint8_t entropy[16]; // fill with hardware RNG
 *   char mnemonic[WYSEED_MNEMONIC_MAX];
 *   wyseed_entropy_to_mnemonic(entropy, 16, mnemonic, sizeof(mnemonic));
 *   
 *   uint8_t seed[64];
 *   wyseed_mnemonic_to_seed(mnemonic, "", seed); // "" = no passphrase
 *   
 *   wyseed_xprv_t master;
 *   wyseed_derive_master(seed, &master);
 *   
 *   wyseed_xprv_t child;
 *   uint32_t path[] = {0x8000002C, 0x80000135, 0x80000000, 0, 0}; // m/44'/309'/0'/0/0
 *   wyseed_derive_path(&master, path, 5, &child);
 *   
 *   char addr[128];
 *   wyseed_ckb_address(&child, addr, sizeof(addr)); // CKB mainnet
 */

#ifndef WYSEED_H
#define WYSEED_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants ─────────────────────────────────────────────── */
#define WYSEED_MNEMONIC_MAX   300   /* enough for 24 words */
#define WYSEED_SEED_LEN        64   /* BIP39 seed output */
#define WYSEED_XPRV_KEY_LEN    32
#define WYSEED_CHAIN_LEN       32
#define WYSEED_PUBKEY_LEN      33   /* compressed secp256k1 */
#define WYSEED_ADDR_MAX       128

/* Error codes */
#define WYSEED_OK              0
#define WYSEED_ERR_INVALID    -1
#define WYSEED_ERR_CHECKSUM   -2
#define WYSEED_ERR_OVERFLOW   -3
#define WYSEED_ERR_KEYPATH    -4

/* ── Types ──────────────────────────────────────────────────── */

/** Extended private key (BIP32 xprv node) */
typedef struct {
    uint8_t  key[32];      /* private key */
    uint8_t  chain[32];    /* chain code */
    uint8_t  pubkey[33];   /* compressed public key (derived lazily) */
    uint32_t index;        /* child index */
    uint8_t  depth;        /* depth in tree */
} wyseed_xprv_t;

/** Address output with metadata */
typedef struct {
    char    address[WYSEED_ADDR_MAX];
    uint8_t pubkey[33];
    uint8_t privkey[32];   /* zero if not requested */
} wyseed_addr_t;

/* ── Core API ───────────────────────────────────────────────── */

/**
 * Convert raw entropy to BIP39 mnemonic.
 * entropy_len: 16 (12 words) or 32 (24 words)
 * Returns WYSEED_OK or error code.
 */
int wyseed_entropy_to_mnemonic(
    const uint8_t *entropy, size_t entropy_len,
    char *mnemonic_out, size_t mnemonic_max
);

/**
 * Validate BIP39 mnemonic checksum.
 * Returns WYSEED_OK if valid, WYSEED_ERR_CHECKSUM if not.
 */
int wyseed_validate_mnemonic(const char *mnemonic);

/**
 * BIP39: mnemonic + optional passphrase → 64-byte seed.
 * passphrase: "" for no passphrase.
 */
void wyseed_mnemonic_to_seed(
    const char *mnemonic,
    const char *passphrase,
    uint8_t seed_out[64]
);

/**
 * BIP32: derive master extended private key from seed.
 */
void wyseed_derive_master(const uint8_t seed[64], wyseed_xprv_t *master_out);

/**
 * BIP32: derive child key at given path.
 * path: array of uint32_t indices (use 0x80000000 | i for hardened)
 * path_len: number of path components
 */
int wyseed_derive_path(
    const wyseed_xprv_t *parent,
    const uint32_t *path, size_t path_len,
    wyseed_xprv_t *child_out
);

/**
 * BIP32: derive single child (one level).
 */
int wyseed_derive_child(
    const wyseed_xprv_t *parent, uint32_t index,
    wyseed_xprv_t *child_out
);

/* ── Address derivation ─────────────────────────────────────── */

/** CKB mainnet address from xprv node (m/44'/309'/0'/0/i) */
int wyseed_ckb_address(const wyseed_xprv_t *xprv, char *addr_out, size_t max);

/** CKB testnet address from xprv node */
int wyseed_ckt_address(const wyseed_xprv_t *xprv, char *addr_out, size_t max);

/** ETH address (0x hex, lowercase) from xprv node (m/44'/60'/0'/0/i) */
int wyseed_eth_address(const wyseed_xprv_t *xprv, char *addr_out, size_t max);

/** BTC P2PKH address from xprv node (m/44'/0'/0'/0/i) */
int wyseed_btc_address(const wyseed_xprv_t *xprv, char *addr_out, size_t max);

/* ── Low-level crypto (exposed for testing) ─────────────────── */

void wyseed_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void wyseed_sha512(const uint8_t *data, size_t len, uint8_t out[64]);
void wyseed_hmac_sha512(const uint8_t *key, size_t klen,
                        const uint8_t *data, size_t dlen,
                        uint8_t out[64]);
void wyseed_pbkdf2_hmac_sha512(
    const uint8_t *pass, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations, uint8_t *out, size_t out_len
);
void wyseed_blake2b_256(const uint8_t *data, size_t len, uint8_t out[32]);
void wyseed_ripemd160(const uint8_t *data, size_t len, uint8_t out[20]);

/** secp256k1: derive compressed public key from 32-byte private key */
int wyseed_secp256k1_pubkey(const uint8_t privkey[32], uint8_t pubkey_out[33]);

/** Wordlist: set custom wordlist (default is embedded English BIP39) */
void wyseed_set_wordlist(const char * const words[2048]);

#ifdef __cplusplus
}
#endif
#endif /* WYSEED_H */
