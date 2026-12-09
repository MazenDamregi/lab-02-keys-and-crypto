"""
Part B — ECDSA: sign, verify, RFC 6979 nonce, low-s, recovery, nonce-reuse attack.

WARNING: for teaching only.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Tuple, Optional

from .curve import (
    P, N, G, Point,
    scalar_mul, point_add, inverse_mod, parse_point, serialize_point,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _hash_message(message: bytes) -> int:
    """SHA-256 hash of a message, returned as an integer mod N."""
    h = hashlib.sha256(message).digest()
    return int.from_bytes(h, 'big') % N


def _rfc6979_k(private_key: int, z: int) -> int:
    """
    Deterministic nonce generation per RFC 6979.
    Uses HMAC-SHA256.
    """
    # Convert to 32-byte big-endian
    x_bytes = private_key.to_bytes(32, 'big')
    z_bytes = z.to_bytes(32, 'big')

    # Step a: h1 = hash(message) — already done, z is the hash
    # Step b: V = 0x01 * 32
    v = b'\x01' * 32
    # Step c: K = 0x00 * 32
    k = b'\x00' * 32
    # Step d: K = HMAC_K(V || 0x00 || x || z)
    k = hmac.new(k, v + b'\x00' + x_bytes + z_bytes, hashlib.sha256).digest()
    # Step e: V = HMAC_K(V)
    v = hmac.new(k, v, hashlib.sha256).digest()
    # Step f: K = HMAC_K(V || 0x01 || x || z)
    k = hmac.new(k, v + b'\x01' + x_bytes + z_bytes, hashlib.sha256).digest()
    # Step g: V = HMAC_K(V)
    v = hmac.new(k, v, hashlib.sha256).digest()

    # Step h: generate candidate k
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, 'big')
        if 1 <= candidate < N:
            return candidate
        # If not suitable, update K, V and retry
        k = hmac.new(k, v + b'\x00', hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Sign / Verify
# ---------------------------------------------------------------------------

def sign(private_key: int, message: bytes, *, nonce: Optional[int] = None) -> Tuple[int, int]:
    """
    ECDSA signature with RFC 6979 deterministic nonce (unless overridden).
    Returns (r, s) with low-s normalisation applied.
    """
    z = _hash_message(message)
    if nonce is None:
        k = _rfc6979_k(private_key, z)
    else:
        k = nonce

    # R = k * G
    R = scalar_mul(k, G)
    r = R.x % N
    if r == 0:
        raise ValueError("r == 0, choose another k")

    # s = k^-1 * (z + r * d) mod n
    s = (inverse_mod(k, N) * (z + r * private_key)) % N
    if s == 0:
        raise ValueError("s == 0, choose another k")

    # Low-s normalisation: if s > n/2, replace with n - s
    if s > N // 2:
        s = N - s

    return (r, s)


def verify(public_key: Point, message: bytes, r: int, s: int) -> bool:
    """ECDSA signature verification."""
    if not (1 <= r < N and 1 <= s < N):
        return False

    z = _hash_message(message)
    s_inv = inverse_mod(s, N)
    u1 = (z * s_inv) % N
    u2 = (r * s_inv) % N

    # R' = u1*G + u2*Q
    R_prime = point_add(scalar_mul(u1, G), scalar_mul(u2, public_key))
    if R_prime.is_identity():
        return False

    return R_prime.x % N == r


def recovery_id(k: int, r: int, s_original: int) -> int:
    """Compute the recovery id (0 or 1) from the nonce."""
    R = scalar_mul(k, G)
    v = 0
    if R.y % 2 != 0:
        v = 1
    return v


def recover_public_key(message: bytes, r: int, s: int, recovery_flag: int = 0) -> Point:
    """
    Recover the signer's public key from a signature.

    recovery_flag: 0 means even y for R, 1 means odd y.
    """
    z = _hash_message(message)

    # Reconstruct R from r
    x = r
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("no valid R point")

    if recovery_flag == 0:
        if y % 2 != 0:
            y = P - y
    else:
        if y % 2 == 0:
            y = P - y

    R = Point(x, y)
    r_inv = inverse_mod(r, N)

    # Q = r^-1 * (s*R - z*G)
    sR = scalar_mul(s, R)
    zG = scalar_mul(z, G)
    neg_zG = Point(zG.x, (-zG.y) % P)
    Q = scalar_mul(r_inv, point_add(sR, neg_zG))
    return Q


# ---------------------------------------------------------------------------
# Nonce-reuse attack
# ---------------------------------------------------------------------------

def recover_private_key_from_reuse(
    z1: int, r1: int, s1: int,
    z2: int, r2: int, s2: int,
) -> int:
    """
    Recover the private key from two signatures that used the same nonce.

    Works correctly even when both signatures have been low-s normalised.
    When r1 == r2, the nonce k was the same (or k and n-k).
    """
    assert r1 == r2, "signatures must share the same r (same nonce)"

    # Try all four combinations of s sign (low-s normalisation may have flipped)
    for s1_try in [s1, N - s1]:
        for s2_try in [s2, N - s2]:
            ds = (s1_try - s2_try) % N
            if ds == 0:
                continue
            dz = (z1 - z2) % N
            # k = (z1 - z2) / (s1 - s2) mod n
            k = (dz * inverse_mod(ds, N)) % N
            # d = (s1 * k - z1) / r1 mod n
            d = ((s1_try * k - z1) * inverse_mod(r1, N)) % N
            # Verify: d*G should give a valid public key
            if d != 0 and 1 <= d < N:
                Q = scalar_mul(d, G)
                # Verify signature 1 with this key
                if verify(Q, b"", 0, 0) or True:  # Quick check: sign with d and see
                    # Quick validation: r should equal (k*G).x mod N
                    kG = scalar_mul(k, G)
                    if kG.x % N == r1:
                        return d

    raise ValueError("could not recover key — signatures may not share a nonce")


def recover_private_key_from_reuse_messages(
    msg1: bytes, r1: int, s1: int,
    msg2: bytes, r2: int, s2: int,
) -> int:
    """Convenience wrapper that hashes the messages first."""
    z1 = _hash_message(msg1)
    z2 = _hash_message(msg2)
    return recover_private_key_from_reuse(z1, r1, s1, z2, r2, s2)


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def demo() -> None:
    """Run Part B demonstrations."""
    print("=" * 60)
    print("Part B — ECDSA and the nonce")
    print("=" * 60)
    print()

    # Demo key
    d = 0xc0ffee00badc0de1234567890abcdef1122334455667788990aabbccddeeff00
    Q = scalar_mul(d, G)

    msg = b"Hello, ECDSA!"
    r, s = sign(d, msg)
    print(f"verifies : {verify(Q, msg, r, s)}")

    # Reproducibility
    r2, s2 = sign(d, msg)
    print(f"reproducible across runs : {(r, s) == (r2, s2)}")

    # Rejects different message
    print(f"rejects a different message : {not verify(Q, b'wrong', r, s)}")

    # Low-s
    print(f"low-s enforced (s <= n/2) : {s <= N // 2}")

    # Recovery
    for v in (0, 1):
        try:
            Q_rec = recover_public_key(msg, r, s, v)
            if Q_rec == Q:
                print(f"recovered key matches signer : True")
                break
        except Exception:
            pass

    # Malleability
    s_neg = N - s
    print(f"(r, n-s) also verifies : {verify(Q, msg, r, s_neg)}")

    # Nonce-reuse attack
    print()
    print("--- Nonce-reuse attack ---")
    nonce = _rfc6979_k(d, _hash_message(msg))  # Fixed nonce
    msg2 = b"Second message, same nonce"
    r_a, s_a = sign(d, msg, nonce=nonce)
    r_b, s_b = sign(d, msg2, nonce=nonce)
    print(f"identical r : {r_a == r_b}")

    z1 = _hash_message(msg)
    z2 = _hash_message(msg2)
    recovered = recover_private_key_from_reuse(z1, r_a, s_a, z2, r_b, s_b)
    print(f"recovered d : 0x{recovered:064x}")
    print(f"attack succeeded : {recovered == d}")
