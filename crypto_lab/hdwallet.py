"""
Part C — BIP-32/39/44 HD wallets.

Mnemonic → PBKDF2 → 512-bit seed → HMAC-SHA512 master key
→ BIP-32 derivation → Ethereum addresses.

Includes parent-key recovery attack and xpub-only derivation.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Tuple, Optional

from .curve import (
    P, N, G, Point,
    scalar_mul, point_add, serialize_point, parse_point,
)
from .address import public_key_to_eth_address


# ---------------------------------------------------------------------------
# BIP-39: Mnemonic → Seed
# ---------------------------------------------------------------------------

def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """
    BIP-39 seed derivation.
    PBKDF2-HMAC-SHA512, 2048 iterations.
    Salt = "mnemonic" + passphrase.
    """
    password = mnemonic.encode('utf-8')
    # Note: the NFKD normalisation is skipped for simplicity in this lab
    salt = ("mnemonic" + passphrase).encode('utf-8')
    return hashlib.pbkdf2_hmac('sha512', password, salt, 2048)


# ---------------------------------------------------------------------------
# BIP-32: Master key derivation
# ---------------------------------------------------------------------------

def master_key_from_seed(seed: bytes) -> Tuple[int, bytes]:
    """
    Derive master private key and chain code from seed.
    Returns (private_key, chain_code).
    """
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    IL = I[:32]  # private key
    IR = I[32:]  # chain code
    key = int.from_bytes(IL, 'big')
    if key == 0 or key >= N:
        raise ValueError("invalid master key")
    return key, IR


# ---------------------------------------------------------------------------
# BIP-32: Child key derivation
# ---------------------------------------------------------------------------

def _ser_32(i: int) -> bytes:
    """Serialize a 32-bit unsigned integer, big-endian."""
    return struct.pack('>I', i)


def _ser_256(k: int) -> bytes:
    """Serialize a 256-bit integer, big-endian."""
    return k.to_bytes(32, 'big')


def _ser_p(point: Point) -> bytes:
    """Serialize a point in compressed SEC1 form."""
    return serialize_point(point, compressed=True)


def derive_child_private(
    parent_key: int, parent_chain_code: bytes, index: int
) -> Tuple[int, bytes]:
    """
    Derive a child private key (BIP-32).

    index >= 0x80000000 → hardened derivation (uses private key in HMAC).
    index <  0x80000000 → normal derivation (uses public key in HMAC).
    """
    if index >= 0x80000000:
        # Hardened: data = 0x00 || ser_256(parent_key) || ser_32(index)
        data = b'\x00' + _ser_256(parent_key) + _ser_32(index)
    else:
        # Normal: data = ser_P(parent_pub) || ser_32(index)
        parent_pub = scalar_mul(parent_key, G)
        data = _ser_p(parent_pub) + _ser_32(index)

    I = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], 'big')
    IR = I[32:]

    child_key = (IL + parent_key) % N
    if IL >= N or child_key == 0:
        raise ValueError("invalid child key")

    return child_key, IR


def derive_child_public(
    parent_pub: Point, parent_chain_code: bytes, index: int
) -> Tuple[Point, bytes]:
    """
    Derive a child public key from an xpub (normal derivation only).

    Cannot derive hardened children without the private key.
    """
    if index >= 0x80000000:
        raise ValueError("cannot derive hardened child from public key alone")

    data = _ser_p(parent_pub) + _ser_32(index)
    I = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], 'big')
    IR = I[32:]

    if IL >= N:
        raise ValueError("invalid child key")

    child_pub = point_add(scalar_mul(IL, G), parent_pub)
    if child_pub.is_identity():
        raise ValueError("invalid child key")

    return child_pub, IR


# ---------------------------------------------------------------------------
# BIP-44 path parsing and derivation
# ---------------------------------------------------------------------------

def parse_path(path: str) -> list[int]:
    """
    Parse a BIP-44 path string like "m/44'/60'/0'/0/0".
    Returns a list of child indices (hardened indices have 0x80000000 added).
    """
    if path.startswith('m/'):
        path = path[2:]
    elif path.startswith('m'):
        path = path[1:]

    if not path:
        return []

    result = []
    for component in path.split('/'):
        component = component.strip()
        if component.endswith("'") or component.endswith("h") or component.endswith("H"):
            index = int(component[:-1]) + 0x80000000
        else:
            index = int(component)
        result.append(index)
    return result


def derive_path_private(
    master_key: int, master_chain_code: bytes, path: str
) -> Tuple[int, bytes]:
    """Derive a private key along a BIP-44 path."""
    indices = parse_path(path)
    key = master_key
    chain_code = master_chain_code
    for index in indices:
        key, chain_code = derive_child_private(key, chain_code, index)
    return key, chain_code


def derive_path_public(
    parent_pub: Point, parent_chain_code: bytes, path: str
) -> Tuple[Point, bytes]:
    """Derive a public key along a path (normal children only)."""
    indices = parse_path(path)
    pub = parent_pub
    cc = parent_chain_code
    for index in indices:
        pub, cc = derive_child_public(pub, cc, index)
    return pub, cc


# ---------------------------------------------------------------------------
# Parent-key recovery attack
# ---------------------------------------------------------------------------

def recover_parent_private_key(
    parent_pub: Point,
    parent_chain_code: bytes,
    child_private_key: int,
    child_index: int,
) -> int:
    """
    Given an xpub (parent_pub, parent_chain_code) and ONE non-hardened
    child private key, recover the parent private key.

    This is why BIP-44 hardens purpose, coin_type and account.
    """
    if child_index >= 0x80000000:
        raise ValueError("cannot recover parent from hardened child")

    # Recompute IL from the public key and chain code (available in xpub)
    data = _ser_p(parent_pub) + _ser_32(child_index)
    I = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], 'big')

    # child_key = IL + parent_key (mod n)
    # Therefore: parent_key = child_key - IL (mod n)
    parent_key = (child_private_key - IL) % N
    return parent_key


# ---------------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------------

def derive_ethereum_address(
    mnemonic: str, path: str = "m/44'/60'/0'/0/0",
    passphrase: str = "",
) -> Tuple[str, int]:
    """
    Full pipeline: mnemonic → seed → master key → path → Ethereum address.
    Returns (address, private_key).
    """
    seed = mnemonic_to_seed(mnemonic, passphrase)
    master_key, master_cc = master_key_from_seed(seed)
    child_key, child_cc = derive_path_private(master_key, master_cc, path)
    child_pub = scalar_mul(child_key, G)
    address = public_key_to_eth_address(child_pub)
    return address, child_key


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def demo() -> None:
    """Run Part C demonstrations."""
    print("=" * 60)
    print("Part C — HD wallets")
    print("=" * 60)
    print()

    mnemonic = "abandon " * 11 + "about"

    seed = mnemonic_to_seed(mnemonic)
    print(f"seed : {seed.hex()[:16]}...")
    print()

    master_key, master_cc = master_key_from_seed(seed)

    # Derive three addresses
    for i in range(3):
        path = f"m/44'/60'/0'/0/{i}"
        addr, key = derive_ethereum_address(mnemonic, path)
        print(f"{path} : {addr}")
    print()

    # Passphrase demonstration
    addr_p1, _ = derive_ethereum_address(mnemonic, passphrase="correct horse")
    addr_p2, _ = derive_ethereum_address(mnemonic, passphrase="correct horse ")
    print(f"passphrase 'correct horse'  : {addr_p1}")
    print(f"passphrase 'correct horse ' : {addr_p2}")
    print()

    # Parent-key recovery attack
    print("--- Parent-key recovery attack ---")
    # Get account-level key (m/44'/60'/0')
    account_key, account_cc = derive_path_private(master_key, master_cc, "m/44'/60'/0'")
    account_pub = scalar_mul(account_key, G)

    # Derive normal children: m/44'/60'/0'/0
    ext_key, ext_cc = derive_child_private(account_key, account_cc, 0)
    ext_pub = scalar_mul(ext_key, G)

    # Derive one child: m/44'/60'/0'/0/0
    child_key, _ = derive_child_private(ext_key, ext_cc, 0)

    # Attack: given ext_pub, ext_cc, child_key → recover ext_key
    recovered = recover_parent_private_key(ext_pub, ext_cc, child_key, 0)
    print(f"recovered parent key matches : {recovered == ext_key}")
    print()

    # Watch-only derivation
    print("--- Watch-only (xpub) derivation ---")
    child_pub, _ = derive_child_public(ext_pub, ext_cc, 0)
    child_pub_from_priv = scalar_mul(child_key, G)
    xpub_addr = public_key_to_eth_address(child_pub)
    priv_addr = public_key_to_eth_address(child_pub_from_priv)
    print(f"xpub-derived address matches : {xpub_addr == priv_addr}")
