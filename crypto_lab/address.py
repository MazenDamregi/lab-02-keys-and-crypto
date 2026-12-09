"""
Ethereum address derivation with EIP-55 mixed-case checksum.

Uses Keccak-256 (via pycryptodome), NOT hashlib.sha3_256.
"""

from __future__ import annotations

from Crypto.Hash import keccak

from .curve import Point, serialize_point


def keccak256(data: bytes) -> bytes:
    """Keccak-256 hash (the pre-standardisation variant used by Ethereum)."""
    return keccak.new(digest_bits=256, data=data).digest()


def sha3(data: bytes) -> bytes:
    """Alias for keccak256."""
    return keccak256(data)


def public_key_to_eth_address(pub: Point) -> str:
    """
    Derive an Ethereum address from a public key.

    Takes the uncompressed SEC1 encoding (without 0x04 prefix),
    hashes with Keccak-256, takes the last 20 bytes, then applies
    EIP-55 mixed-case checksum.
    """
    # Uncompressed key without the 0x04 prefix
    pub_bytes = pub.x.to_bytes(32, 'big') + pub.y.to_bytes(32, 'big')
    h = keccak256(pub_bytes)
    addr_bytes = h[-20:]
    return eip55_checksum(addr_bytes.hex())


def eip55_checksum(address: str) -> str:
    """
    Apply EIP-55 mixed-case checksum to a hex address string.

    The input can be with or without '0x' prefix, and in any case.
    Returns '0x' + checksummed hex.
    """
    addr = address.lower().replace('0x', '')
    # Hash the lowercase hex string (not the bytes!)
    h = keccak256(addr.encode('ascii')).hex()

    result = '0x'
    for i, c in enumerate(addr):
        if c in '0123456789':
            result += c
        else:
            # If the corresponding nibble of the hash is >= 8, uppercase
            if int(h[i], 16) >= 8:
                result += c.upper()
            else:
                result += c.lower()

    return result
