"""
Part A — secp256k1 curve arithmetic.

Finite-field arithmetic, point addition/doubling, scalar multiplication
(double-and-add and Montgomery ladder), SEC1 serialisation.

WARNING: This code is for teaching only.  The scalar multiplication is
not constant-time and nothing is hardened against side channels.
"""

from __future__ import annotations

from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# secp256k1 domain parameters
# ---------------------------------------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


# ---------------------------------------------------------------------------
# Modular arithmetic
# ---------------------------------------------------------------------------

def inverse_mod(a: int, m: int) -> int:
    """Modular inverse using Fermat's little theorem: a^(m-2) mod m."""
    if a % m == 0:
        raise ValueError("zero has no inverse")
    return pow(a, m - 2, m)


# ---------------------------------------------------------------------------
# Point representation
# ---------------------------------------------------------------------------

class Point:
    """A point on secp256k1, or the identity (point at infinity)."""

    __slots__ = ("x", "y")

    def __init__(self, x: Optional[int], y: Optional[int]):
        self.x = x
        self.y = y

    @staticmethod
    def identity() -> "Point":
        return Point(None, None)

    def is_identity(self) -> bool:
        return self.x is None and self.y is None

    def is_on_curve(self) -> bool:
        if self.is_identity():
            return True
        return (self.y * self.y - self.x * self.x * self.x - A * self.x - B) % P == 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return NotImplemented
        if self.is_identity() and other.is_identity():
            return True
        return self.x == other.x and self.y == other.y

    def __neg__(self) -> "Point":
        if self.is_identity():
            return self
        return Point(self.x, (-self.y) % P)

    def __repr__(self) -> str:
        if self.is_identity():
            return "Point(IDENTITY)"
        return f"Point(0x{self.x:064x}, 0x{self.y:064x})"

    def __hash__(self) -> int:
        return hash((self.x, self.y))


# The generator point
G = Point(Gx, Gy)


# ---------------------------------------------------------------------------
# Curve operations
# ---------------------------------------------------------------------------

def point_add(p1: Point, p2: Point) -> Point:
    """Add two points on secp256k1."""
    if p1.is_identity():
        return p2
    if p2.is_identity():
        return p1

    if p1.x == p2.x:
        if p1.y != p2.y:
            # P + (-P) = O
            return Point.identity()
        # Doubling
        return point_double(p1)

    # Different x coordinates
    lam = ((p2.y - p1.y) * inverse_mod(p2.x - p1.x, P)) % P
    x3 = (lam * lam - p1.x - p2.x) % P
    y3 = (lam * (p1.x - x3) - p1.y) % P
    return Point(x3, y3)


def point_double(p: Point) -> Point:
    """Double a point on secp256k1."""
    if p.is_identity():
        return p
    if p.y == 0:
        return Point.identity()

    lam = ((3 * p.x * p.x + A) * inverse_mod(2 * p.y, P)) % P
    x3 = (lam * lam - 2 * p.x) % P
    y3 = (lam * (p.x - x3) - p.y) % P
    return Point(x3, y3)


def scalar_mul(k: int, p: Point) -> Point:
    """
    Scalar multiplication by double-and-add.

    WARNING: not constant-time — leaks the key through timing.
    """
    if k < 0:
        k = k % N
    if k == 0:
        return Point.identity()

    result = Point.identity()
    addend = Point(p.x, p.y)

    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1

    return result


def scalar_mul_ladder(k: int, p: Point) -> Point:
    """
    Montgomery ladder scalar multiplication — constant number of operations
    regardless of the bits of k.
    """
    if k < 0:
        k = k % N
    if k == 0:
        return Point.identity()

    r0 = Point.identity()
    r1 = Point(p.x, p.y)

    for i in range(k.bit_length() - 1, -1, -1):
        if (k >> i) & 1:
            r0 = point_add(r0, r1)
            r1 = point_double(r1)
        else:
            r1 = point_add(r0, r1)
            r0 = point_double(r0)

    return r0


# ---------------------------------------------------------------------------
# SEC1 serialisation
# ---------------------------------------------------------------------------

def serialize_point(p: Point, compressed: bool = True) -> bytes:
    """Serialize a point in SEC1 format."""
    if p.is_identity():
        return b'\x00'
    if compressed:
        prefix = b'\x02' if p.y % 2 == 0 else b'\x03'
        return prefix + p.x.to_bytes(32, 'big')
    else:
        return b'\x04' + p.x.to_bytes(32, 'big') + p.y.to_bytes(32, 'big')


def parse_point(data: bytes) -> Point:
    """Parse a SEC1-encoded point."""
    if len(data) == 0:
        raise ValueError("empty input")

    prefix = data[0]
    if prefix == 0x04:
        if len(data) != 65:
            raise ValueError("invalid uncompressed point length")
        x = int.from_bytes(data[1:33], 'big')
        y = int.from_bytes(data[33:65], 'big')
        pt = Point(x, y)
        if not pt.is_on_curve():
            raise ValueError("point is not on the curve")
        return pt
    elif prefix in (0x02, 0x03):
        if len(data) != 33:
            raise ValueError("invalid compressed point length")
        x = int.from_bytes(data[1:33], 'big')
        # Recover y from x: y^2 = x^3 + 7 mod P
        y_sq = (pow(x, 3, P) + B) % P
        # Modular square root: y = y_sq^((P+1)/4) mod P  (works because P ≡ 3 mod 4)
        y = pow(y_sq, (P + 1) // 4, P)
        if (y * y) % P != y_sq:
            raise ValueError("x does not correspond to a point on the curve")
        # Choose correct parity
        if (y % 2) != (prefix - 0x02):
            y = P - y
        pt = Point(x, y)
        return pt
    else:
        raise ValueError(f"invalid SEC1 prefix: 0x{prefix:02x}")


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def demo() -> None:
    """Run Part A demonstrations."""
    print("=" * 60)
    print("Part A — Curve arithmetic (secp256k1)")
    print("=" * 60)
    print()

    print(f"G on curve : {G.is_on_curve()}")
    print()

    # 2G
    g2 = scalar_mul(2, G)
    g2_add = point_add(G, G)
    print(f"2*G x = 0x{g2.x:064x}")
    print(f"G + G == 2*G : {g2 == g2_add}")
    print()

    # n*G = O
    nG = scalar_mul(N, G)
    print(f"n*G is the identity : {nG.is_identity()}")

    # (n-1)*G + G = O
    n1G = scalar_mul(N - 1, G)
    check = point_add(n1G, G)
    print(f"(n-1)*G + G is the identity : {check.is_identity()}")
    print()

    # Montgomery ladder equivalence
    k_test = 0xdeadbeef1234567890
    da_result = scalar_mul(k_test, G)
    ml_result = scalar_mul_ladder(k_test, G)
    print(f"double-and-add == Montgomery ladder : {da_result == ml_result}")
    print()

    # SEC1
    comp = serialize_point(G, compressed=True)
    uncomp = serialize_point(G, compressed=False)
    print(f"Compressed G  : {comp.hex()}")
    print(f"Uncompressed G: {uncomp.hex()[:20]}...")
    print(f"parse(serialize(G)) == G : {parse_point(comp) == G and parse_point(uncomp) == G}")
