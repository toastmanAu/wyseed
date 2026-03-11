#!/usr/bin/env python3
"""
wySeed v1.0.0 — BIP39/BIP32 HD wallet seed phrase generator
Supports: CKB (Nervos), ETH (Ethereum), BTC (Bitcoin)

WARNING: This tool generates cryptographic keys.
For high-value wallets, run on an air-gapped machine.
NEVER share your seed phrase. NEVER store it digitally.
"""

import os
import sys
import hashlib
import hmac
import struct
import argparse
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERSION = "1.0.0"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_A = 0
SECP256K1_B = 7
SECP256K1_Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

WORDLIST_URLS = [
    "https://raw.githubusercontent.com/trezor/python-mnemonic/master/src/mnemonic/wordlist/english.txt",
    "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt",
]

# ---------------------------------------------------------------------------
# Wordlist loading
# ---------------------------------------------------------------------------

def find_wordlist() -> list[str]:
    """Locate or download the BIP39 English wordlist."""
    candidates = [
        Path(__file__).parent.parent / "wordlists" / "english.txt",
        Path(__file__).parent / "wordlists" / "english.txt",
        Path.home() / ".wyseed" / "english.txt",
    ]
    for path in candidates:
        if path.exists():
            words = path.read_text().split()
            if len(words) == 2048:
                return words

    # Download as last resort
    print("Wordlist not found locally — downloading from GitHub...", file=sys.stderr)
    dest = Path.home() / ".wyseed" / "english.txt"
    dest.parent.mkdir(parents=True, exist_ok=True)
    for url in WORDLIST_URLS:
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                text = r.read().decode()
            words = text.split()
            if len(words) == 2048:
                dest.write_text(text)
                print(f"Saved to {dest}", file=sys.stderr)
                return words
        except Exception:
            continue
    raise RuntimeError("Could not locate or download BIP39 wordlist.")


# ---------------------------------------------------------------------------
# BIP39 — Entropy → Mnemonic
# ---------------------------------------------------------------------------

def entropy_to_mnemonic(entropy: bytes, wordlist: list[str]) -> str:
    """Convert raw entropy bytes to a BIP39 mnemonic string."""
    assert len(entropy) in (16, 20, 24, 28, 32), "Invalid entropy length"
    # Append checksum bits
    h = hashlib.sha256(entropy).digest()
    checksum_bits = len(entropy) * 8 // 32
    # Build full bit string
    bits = bin(int.from_bytes(entropy, "big"))[2:].zfill(len(entropy) * 8)
    checksum = bin(h[0])[2:].zfill(8)[:checksum_bits]
    bits += checksum
    # Split into 11-bit groups
    words = []
    for i in range(0, len(bits), 11):
        idx = int(bits[i:i+11], 2)
        words.append(wordlist[idx])
    return " ".join(words)


def mnemonic_to_entropy(mnemonic: str, wordlist: list[str]) -> bytes:
    """Convert a mnemonic back to entropy (validates checksum)."""
    words = mnemonic.strip().lower().split()
    word_to_idx = {w: i for i, w in enumerate(wordlist)}
    try:
        indices = [word_to_idx[w] for w in words]
    except KeyError as e:
        raise ValueError(f"Unknown word in mnemonic: {e}")

    bits = "".join(bin(i)[2:].zfill(11) for i in indices)
    total_bits = len(bits)
    checksum_bits = total_bits // 33
    entropy_bits = total_bits - checksum_bits

    entropy_int = int(bits[:entropy_bits], 2)
    entropy = entropy_int.to_bytes(entropy_bits // 8, "big")
    expected_checksum = bin(hashlib.sha256(entropy).digest()[0])[2:].zfill(8)[:checksum_bits]
    actual_checksum = bits[entropy_bits:]

    if actual_checksum != expected_checksum:
        raise ValueError("Mnemonic checksum invalid")
    return entropy


# ---------------------------------------------------------------------------
# BIP39 — Mnemonic → Seed
# ---------------------------------------------------------------------------

def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Derive 64-byte seed from mnemonic using PBKDF2-HMAC-SHA512."""
    m = mnemonic.strip().encode("utf-8")
    salt = ("mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048)


# ---------------------------------------------------------------------------
# secp256k1 — Point arithmetic (pure Python)
# ---------------------------------------------------------------------------

def _modinv(a: int, m: int) -> int:
    """Modular inverse via extended Euclidean algorithm."""
    if a < 0:
        a = a % m
    g, x, _ = _extended_gcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m

def _extended_gcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x

def _point_add(P, Q):
    """Add two secp256k1 points."""
    if P is None:
        return Q
    if Q is None:
        return P
    px, py = P
    qx, qy = Q
    if px == qx:
        if py != qy:
            return None  # Point at infinity
        # Point doubling
        lam = (3 * px * px + SECP256K1_A) * _modinv(2 * py, SECP256K1_P) % SECP256K1_P
    else:
        lam = (qy - py) * _modinv(qx - px, SECP256K1_P) % SECP256K1_P
    rx = (lam * lam - px - qx) % SECP256K1_P
    ry = (lam * (px - rx) - py) % SECP256K1_P
    return rx, ry

def _point_mul(k: int, P):
    """Scalar multiplication using double-and-add."""
    result = None
    addend = P
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result

G = (SECP256K1_Gx, SECP256K1_Gy)

def privkey_to_pubkey(privkey: bytes, compressed: bool = True) -> bytes:
    """Derive secp256k1 public key from private key bytes."""
    k = int.from_bytes(privkey, "big")
    if not (1 <= k < SECP256K1_N):
        raise ValueError("Private key out of range")
    x, y = _point_mul(k, G)
    if compressed:
        prefix = b'\x02' if y % 2 == 0 else b'\x03'
        return prefix + x.to_bytes(32, "big")
    else:
        return b'\x04' + x.to_bytes(32, "big") + y.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# BIP32 — HD key derivation
# ---------------------------------------------------------------------------

def derive_master_key(seed: bytes) -> tuple[bytes, bytes]:
    """Derive BIP32 master private key and chain code from seed."""
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    il, ir = I[:32], I[32:]
    if int.from_bytes(il, "big") >= SECP256K1_N or int.from_bytes(il, "big") == 0:
        raise ValueError("Invalid master key (astronomically unlikely)")
    return il, ir  # (privkey, chaincode)


def derive_child_key(privkey: bytes, chaincode: bytes, index: int) -> tuple[bytes, bytes]:
    """Derive a BIP32 child private key at the given index."""
    hardened = index >= 0x80000000
    if hardened:
        data = b'\x00' + privkey + struct.pack(">I", index)
    else:
        pubkey = privkey_to_pubkey(privkey, compressed=True)
        data = pubkey + struct.pack(">I", index)
    I = hmac.new(chaincode, data, hashlib.sha512).digest()
    il, ir = I[:32], I[32:]
    il_int = int.from_bytes(il, "big")
    if il_int >= SECP256K1_N:
        raise ValueError("Derived key is invalid (retry with next index)")
    child_key_int = (il_int + int.from_bytes(privkey, "big")) % SECP256K1_N
    if child_key_int == 0:
        raise ValueError("Derived key is zero (retry with next index)")
    child_key = child_key_int.to_bytes(32, "big")
    return child_key, ir  # (child_privkey, child_chaincode)


def derive_path(seed: bytes, path: str) -> bytes:
    """Derive private key from BIP32 path string like m/44'/309'/0'/0/0."""
    privkey, chaincode = derive_master_key(seed)
    parts = path.strip().split("/")
    if parts[0] != "m":
        raise ValueError(f"Path must start with 'm': {path}")
    for part in parts[1:]:
        if part.endswith("'"):
            index = int(part[:-1]) + 0x80000000
        else:
            index = int(part)
        privkey, chaincode = derive_child_key(privkey, chaincode, index)
    return privkey


# ---------------------------------------------------------------------------
# Keccak-256 — pure Python implementation
# ---------------------------------------------------------------------------

# Keccak-f[1600] round constants
_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_KECCAK_RHO = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
]

_KECCAK_PI = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
]

def _keccak_f(state: list[int]) -> list[int]:
    """Keccak-f[1600] permutation."""
    for rc in _KECCAK_RC:
        # Theta
        C = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
        D = [C[(x-1) % 5] ^ ((C[(x+1) % 5] << 1 | C[(x+1) % 5] >> 63) & 0xFFFFFFFFFFFFFFFF) for x in range(5)]
        state = [state[x] ^ D[x % 5] for x in range(25)]
        # Rho and Pi
        last = state[1]
        for x in range(24):
            idx = _KECCAK_PI[x]
            temp = state[idx]
            rot = _KECCAK_RHO[x]
            state[idx] = ((last << rot) | (last >> (64 - rot))) & 0xFFFFFFFFFFFFFFFF
            last = temp
        # Chi
        for y in range(0, 25, 5):
            T = state[y:y+5]
            for x in range(5):
                state[y+x] = T[x] ^ ((~T[(x+1) % 5]) & T[(x+2) % 5]) & 0xFFFFFFFFFFFFFFFF
        # Iota
        state[0] ^= rc
    return state

def keccak256(data: bytes) -> bytes:
    """Compute Keccak-256 hash (NOT SHA3-256 — they differ in padding)."""
    rate = 136  # (1600 - 256*2) / 8
    # Padding: append 0x01, zero-pad to rate boundary, set last bit
    msg = bytearray(data)
    msg.append(0x01)
    msg += b'\x00' * (rate - len(msg) % rate)
    msg[-1] |= 0x80

    # Initialize state (25 x uint64)
    state = [0] * 25

    # Absorb
    for block_start in range(0, len(msg), rate):
        block = msg[block_start:block_start + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i*8:(i+1)*8], "little")
            state[i] ^= lane
        state = _keccak_f(state)

    # Squeeze first 32 bytes
    out = bytearray()
    for i in range(4):
        out += state[i].to_bytes(8, "little")
    return bytes(out)


# ---------------------------------------------------------------------------
# Address derivation
# ---------------------------------------------------------------------------

# --- CKB ---

_BECH32M_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3

def _bech32m_polymod(values: list[int]) -> int:
    GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk

def _bech32m_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def _bech32m_create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = _bech32m_hrp_expand(hrp) + data
    polymod = _bech32m_polymod(values + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]

def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret

def bech32m_encode(hrp: str, witprog: bytes) -> str:
    """Encode bytes as bech32m string."""
    data = _convertbits(witprog, 8, 5)
    checksum = _bech32m_create_checksum(hrp, data)
    combined = data + checksum
    return hrp + "1" + "".join(_BECH32M_CHARSET[d] for d in combined)

def ckb_address(pubkey_compressed: bytes, testnet: bool = False) -> str:
    """
    Derive CKB full address (bech32m) from compressed public key.
    Uses SECP256K1/blake160 lock — the standard single-sig lock.
    Format: bech32m of [payload_format=0x00] + [code_hash 32B] + [hash_type 1B] + [args 20B]
    """
    hrp = "ckt" if testnet else "ckb"

    # blake160 of compressed pubkey
    # CKB uses blake2b with personalization "ckb-default-hash"
    import hashlib as _hl
    blake = _hl.new("blake2b", digest_size=32, person=b"ckb-default-hash")
    blake.update(pubkey_compressed)
    args = blake.digest()[:20]  # first 20 bytes

    # SECP256K1/blake160 code hash (fixed, from CKB genesis)
    # This is the well-known type ID for the secp256k1_blake160_sighash_all script
    SECP256K1_BLAKE160_CODE_HASH = bytes.fromhex(
        "9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8"
    )
    HASH_TYPE_TYPE = bytes([0x01])  # type script hash type

    # Full payload: format_type(1) + code_hash(32) + hash_type(1) + args(20)
    # format 0x00 = "full" bech32m address
    payload = bytes([0x00]) + SECP256K1_BLAKE160_CODE_HASH + HASH_TYPE_TYPE + args
    return bech32m_encode(hrp, payload)


# --- ETH ---

def eth_address(pubkey_compressed: bytes) -> str:
    """Derive Ethereum address from compressed public key."""
    # Need uncompressed pubkey (without 0x04 prefix for keccak input)
    k = int.from_bytes(pubkey_compressed[1:], "big")
    prefix = pubkey_compressed[0]
    # Recover y from x (secp256k1: y^2 = x^3 + 7 mod p)
    x = k
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y % 2) != (prefix - 2):  # prefix 0x02=even, 0x03=odd
        y = SECP256K1_P - y
    uncompressed_pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    h = keccak256(uncompressed_pub)
    return "0x" + h[12:].hex()


# --- BTC ---

_BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def base58check_encode(payload: bytes) -> str:
    """Encode bytes with Base58Check (version byte prepended by caller)."""
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    data = payload + checksum
    # Count leading zero bytes → leading '1's
    count = 0
    for b in data:
        if b == 0:
            count += 1
        else:
            break
    n = int.from_bytes(data, "big")
    result = []
    while n:
        n, r = divmod(n, 58)
        result.append(chr(_BASE58_ALPHABET[r]))
    result.extend("1" * count)
    return "".join(reversed(result))

def btc_address(pubkey_compressed: bytes) -> str:
    """Derive legacy P2PKH Bitcoin address from compressed public key."""
    sha = hashlib.sha256(pubkey_compressed).digest()
    ripe = hashlib.new("ripemd160", sha).digest()
    versioned = b'\x00' + ripe  # mainnet P2PKH
    return base58check_encode(versioned)


# ---------------------------------------------------------------------------
# High-level address derivation for all chains
# ---------------------------------------------------------------------------

def derive_addresses(seed: bytes, count: int = 3, testnet: bool = False) -> dict:
    """Derive addresses for CKB, ETH, BTC from seed."""
    chains = {
        "CKB": {
            "coin": 309,
            "path_prefix": "m/44'/309'/0'/0",
            "compatible": "Neuron, imToken, JoyID",
        },
        "ETH": {
            "coin": 60,
            "path_prefix": "m/44'/60'/0'/0",
            "compatible": "MetaMask, imToken",
        },
        "BTC": {
            "coin": 0,
            "path_prefix": "m/44'/0'/0'/0",
            "compatible": "imToken",
        },
    }

    results = {}
    for chain, info in chains.items():
        addrs = []
        for i in range(count):
            path = f"{info['path_prefix']}/{i}"
            privkey = derive_path(seed, path)
            pubkey = privkey_to_pubkey(privkey, compressed=True)

            if chain == "CKB":
                addr = ckb_address(pubkey, testnet=testnet)
            elif chain == "ETH":
                addr = eth_address(pubkey)
            elif chain == "BTC":
                addr = btc_address(pubkey)

            addrs.append(addr)

            # Clear privkey from local vars (best effort)
            privkey = b'\x00' * len(privkey)

        results[chain] = {**info, "addresses": addrs}
    return results


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def print_banner():
    title = f"wySeed v{VERSION}"
    width = 44
    pad = (width - len(title) - 2) // 2
    print(f"\033[96m╔{'═' * width}╗")
    print(f"║{' ' * pad}{title}{' ' * (width - pad - len(title))}║")
    print(f"╚{'═' * width}╝\033[0m")
    print()

def print_mnemonic(mnemonic: str):
    words = mnemonic.split()
    n = len(words)
    print("\033[93m⚠  WRITE THIS DOWN — NEVER SHARE IT — STORE OFFLINE\033[0m")
    print()
    print(f"Seed phrase ({n} words):")
    # Print in rows of 6
    for row_start in range(0, n, 6):
        row = words[row_start:row_start+6]
        # Include index numbers for easier writing
        parts = [f"{row_start+j+1:>2}. {w:<10}" for j, w in enumerate(row)]
        print("  " + "  ".join(parts))
    print()

def print_addresses(chain_results: dict, count: int):
    for chain, info in chain_results.items():
        coin = info["coin"]
        compatible = info["compatible"]
        path = info["path_prefix"]
        print(f"  \033[1m{chain} (coin {coin})\033[0m — compatible with: {compatible}")
        print(f"  Path: {path}/i")
        for i, addr in enumerate(info["addresses"]):
            print(f"  [{i}]  {addr}")
        print()

def print_warning():
    print()
    print("\033[90m─────────────────────────────────────────────────────────────\033[0m")
    print("\033[90mThis tool generates cryptographic keys.")
    print("Verify on an air-gapped machine for high-value wallets.\033[0m")
    print("\033[90m─────────────────────────────────────────────────────────────\033[0m")


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------

def entropy_from_dice(rolls_str: str, n_bytes: int) -> bytes:
    """Convert dice roll string to entropy via SHA256. Rolls are d6 values 1-6."""
    rolls = [r.strip() for r in rolls_str.replace(",", " ").split() if r.strip()]
    for r in rolls:
        if not r.isdigit() or not (1 <= int(r) <= 6):
            raise ValueError(f"Invalid dice roll: '{r}' (expected 1-6)")
    needed = 50 if n_bytes == 16 else 99
    if len(rolls) < needed:
        raise ValueError(f"Need at least {needed} d6 rolls for {n_bytes*8}-bit entropy, got {len(rolls)}")
    roll_bytes = ",".join(rolls).encode()
    return hashlib.sha256(roll_bytes).digest()[:n_bytes]


def entropy_from_coins(flips_str: str, n_bytes: int) -> bytes:
    """Convert coin flip string (H/T or 1/0) to entropy via SHA256."""
    flips = flips_str.upper().replace(" ", "").replace(",", "")
    for c in flips:
        if c not in "HT10":
            raise ValueError(f"Invalid coin flip: '{c}' (expected H/T or 1/0)")
    needed = n_bytes * 8
    if len(flips) < needed:
        raise ValueError(f"Need at least {needed} coin flips for {n_bytes*8}-bit entropy, got {len(flips)}")
    return hashlib.sha256(flips.encode()).digest()[:n_bytes]


def entropy_from_cards(cards_str: str, n_bytes: int) -> bytes:
    """Convert card draw order to entropy via SHA256."""
    cards = [c.strip() for c in cards_str.replace(",", " ").split() if c.strip()]
    ranks = set("A23456789TJQK")
    suits = set("hdcs")
    for card in cards:
        if len(card) < 2 or card[:-1].upper() not in ranks or card[-1].lower() not in suits:
            raise ValueError(f"Invalid card: '{card}' (expected e.g. Ah, Kd, 2s, Jh)")
    if len(cards) < 16:
        raise ValueError(f"Need at least 16 cards drawn, got {len(cards)}")
    return hashlib.sha256(",".join(cards).encode()).digest()[:n_bytes]


def entropy_from_text(text: str, n_bytes: int) -> bytes:
    """Convert typed text to entropy via SHA256 (weakest — humans are bad at random)."""
    if len(text) < 20:
        raise ValueError("Text must be at least 20 characters for reasonable entropy")
    return hashlib.sha256(text.encode()).digest()[:n_bytes]


def cmd_generate(args, wordlist):
    # Generate entropy — custom source or OS random
    n_bits = 128 if args.words == 12 else 256
    n_bytes = n_bits // 8
    custom_source = None

    if hasattr(args, 'dice') and args.dice:
        entropy = entropy_from_dice(args.dice, n_bytes)
        custom_source = "dice rolls"
    elif hasattr(args, 'coins') and args.coins:
        entropy = entropy_from_coins(args.coins, n_bytes)
        custom_source = "coin flips"
    elif hasattr(args, 'cards') and args.cards:
        entropy = entropy_from_cards(args.cards, n_bytes)
        custom_source = "card draws"
    elif hasattr(args, 'text') and args.text:
        print("\033[93m⚠  Text entropy is weak — use dice or coins for high-value wallets\033[0m", file=sys.stderr)
        entropy = entropy_from_text(args.text, n_bytes)
        custom_source = "typed text (SHA256)"
    else:
        entropy = os.urandom(n_bytes)

    mnemonic = entropy_to_mnemonic(entropy, wordlist)
    seed = mnemonic_to_seed(mnemonic, args.passphrase)

    print_banner()
    if custom_source:
        print(f"\033[90mEntropy source: {custom_source} → SHA256 → BIP39\033[0m")
        print()
    print_mnemonic(mnemonic)

    print(f"Derived addresses (m/44'/" + "{coin}'/0'/0/i):")
    print()
    chain_results = derive_addresses(seed, count=args.count, testnet=args.testnet)
    print_addresses(chain_results, args.count)

    # Best-effort clear of sensitive data
    entropy = b'\x00' * len(entropy)
    seed = b'\x00' * len(seed)

    print_warning()


def cmd_derive(args, wordlist):
    mnemonic = " ".join(args.mnemonic)
    # Validate first
    try:
        mnemonic_to_entropy(mnemonic, wordlist)
    except ValueError as e:
        print(f"\033[91m✗ Mnemonic error: {e}\033[0m", file=sys.stderr)
        sys.exit(1)

    seed = mnemonic_to_seed(mnemonic, args.passphrase)

    print_banner()
    print(f"Derived addresses (m/44'/" + "{coin}'/0'/0/i):")
    print()
    chain_results = derive_addresses(seed, count=args.count, testnet=args.testnet)
    print_addresses(chain_results, args.count)

    seed = b'\x00' * len(seed)
    print_warning()


def cmd_verify(args, wordlist):
    mnemonic = " ".join(args.mnemonic)
    try:
        entropy = mnemonic_to_entropy(mnemonic, wordlist)
        word_count = len(mnemonic.split())
        print(f"\033[92m✓ Valid — {word_count}-word BIP39 mnemonic (entropy: {len(entropy)*8} bits)\033[0m")
    except ValueError as e:
        print(f"\033[91m✗ Invalid: {e}\033[0m", file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="wyseed",
        description="wySeed — BIP39/BIP32 HD wallet seed phrase generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  wyseed generate                            # 12-word phrase + addresses
  wyseed generate --words 24                 # 24-word phrase
  wyseed generate --passphrase "my secret"   # with BIP39 passphrase
  wyseed generate --testnet                  # CKB testnet addresses
  wyseed derive abandon abandon ... about    # derive from existing phrase
  wyseed verify abandon abandon ... about    # validate checksum only
        """,
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # generate
    gen = sub.add_parser("generate", help="Generate a new seed phrase and derive addresses")
    gen.add_argument("--words", type=int, choices=[12, 24], default=12,
                     help="Number of mnemonic words (default: 12)")
    gen.add_argument("--passphrase", default="", metavar="PASS",
                     help="Optional BIP39 passphrase (25th word)")
    gen.add_argument("--count", type=int, default=3, metavar="N",
                     help="Number of addresses per chain (default: 3)")
    gen.add_argument("--testnet", action="store_true",
                     help="Use testnet addresses for CKB (hrp: ckt)")
    gen.add_argument("--dice", metavar="ROLLS",
                     help="Custom entropy from dice rolls e.g. '1,3,6,2,4,1,5' (d6 values)")
    gen.add_argument("--coins", metavar="FLIPS",
                     help="Custom entropy from coin flips e.g. 'HTHHTTH' (H=1, T=0)")
    gen.add_argument("--cards", metavar="DRAWS",
                     help="Custom entropy from card draw order e.g. 'Ah,Kd,2s,Jh,7c...'")
    gen.add_argument("--text", metavar="TEXT",
                     help="Custom entropy from typed text (SHA256 hashed — weakest option)")

    # derive
    der = sub.add_parser("derive", help="Derive addresses from an existing mnemonic")
    der.add_argument("mnemonic", nargs="+", help="Mnemonic words")
    der.add_argument("--passphrase", default="", metavar="PASS",
                     help="Optional BIP39 passphrase")
    der.add_argument("--count", type=int, default=3, metavar="N",
                     help="Number of addresses per chain (default: 3)")
    der.add_argument("--testnet", action="store_true",
                     help="Use testnet addresses for CKB (hrp: ckt)")

    # verify
    ver = sub.add_parser("verify", help="Validate a mnemonic checksum")
    ver.add_argument("mnemonic", nargs="+", help="Mnemonic words")

    args = parser.parse_args()

    try:
        wordlist = find_wordlist()
    except RuntimeError as e:
        print(f"\033[91m✗ {e}\033[0m", file=sys.stderr)
        sys.exit(1)

    if args.command == "generate":
        cmd_generate(args, wordlist)
    elif args.command == "derive":
        cmd_derive(args, wordlist)
    elif args.command == "verify":
        cmd_verify(args, wordlist)


if __name__ == "__main__":
    main()

