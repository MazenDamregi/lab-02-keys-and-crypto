"""
Test suite for Lab 02 — 64 tests.

Covers: curve arithmetic, SEC1, ECDSA, nonce-reuse attack,
        BIP-32/39/44 HD wallets, Ethereum addresses, PQC comparison.
"""

import hashlib
import pytest

from crypto_lab.curve import (
    P, N, G, A, B,
    Point, inverse_mod, point_add, point_double,
    scalar_mul, scalar_mul_ladder,
    serialize_point, parse_point,
)
from crypto_lab.ecdsa import (
    sign, verify, recover_public_key, _hash_message, _rfc6979_k,
    recover_private_key_from_reuse,
)
from crypto_lab.hdwallet import (
    mnemonic_to_seed, master_key_from_seed,
    derive_child_private, derive_child_public,
    derive_path_private, derive_ethereum_address,
    recover_parent_private_key, parse_path,
)
from crypto_lab.address import keccak256, eip55_checksum, public_key_to_eth_address
from crypto_lab.pqc import comparison_table, EXPOSURE


# ===========================================================================
# Part A — Curve arithmetic (16 tests)
# ===========================================================================

class TestInverseMod:
    def test_basic(self):
        assert (3 * inverse_mod(3, P)) % P == 1

    def test_one(self):
        assert inverse_mod(1, P) == 1

    def test_zero_raises(self):
        with pytest.raises(ValueError):
            inverse_mod(0, P)


class TestPointOnCurve:
    def test_generator_on_curve(self):
        assert G.is_on_curve()

    def test_identity_on_curve(self):
        assert Point.identity().is_on_curve()

    def test_off_curve(self):
        p = Point(1, 1)
        assert not p.is_on_curve()


class TestPointAdd:
    def test_add_identity(self):
        assert point_add(G, Point.identity()) == G
        assert point_add(Point.identity(), G) == G

    def test_add_negation(self):
        neg_G = Point(G.x, (-G.y) % P)
        result = point_add(G, neg_G)
        assert result.is_identity()

    def test_double_via_add(self):
        """G + G should equal 2*G."""
        g_plus_g = point_add(G, G)
        g_times_2 = scalar_mul(2, G)
        assert g_plus_g == g_times_2

    def test_associativity(self):
        a = scalar_mul(3, G)
        b = scalar_mul(7, G)
        c = scalar_mul(11, G)
        assert point_add(point_add(a, b), c) == point_add(a, point_add(b, c))


class TestPointDouble:
    def test_double_generator(self):
        g2 = point_double(G)
        assert g2.is_on_curve()
        # Published 2G x-coordinate
        assert g2.x == 0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5

    def test_double_identity(self):
        assert point_double(Point.identity()).is_identity()

    def test_double_y_zero(self):
        # Point with y=0 doubles to identity
        # We can't easily find one on secp256k1, so test the code path
        p = Point(0, 0)
        # y=0 path
        result = point_double(p)
        assert result.is_identity()


class TestScalarMul:
    def test_n_times_G_is_identity(self):
        result = scalar_mul(N, G)
        assert result.is_identity()

    def test_n_minus_1_plus_one(self):
        n1G = scalar_mul(N - 1, G)
        result = point_add(n1G, G)
        assert result.is_identity()

    def test_one_times_G(self):
        assert scalar_mul(1, G) == G

    def test_zero_times_G(self):
        assert scalar_mul(0, G).is_identity()

    def test_ladder_equals_double_and_add(self):
        k = 0xdeadbeef1234567890abcdef
        assert scalar_mul(k, G) == scalar_mul_ladder(k, G)

    def test_ladder_multiple_values(self):
        for k in [1, 2, 3, 100, N - 1]:
            assert scalar_mul(k, G) == scalar_mul_ladder(k, G)


class TestSEC1:
    def test_compressed_G(self):
        data = serialize_point(G, compressed=True)
        assert len(data) == 33
        assert data[0] in (0x02, 0x03)
        assert data.hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

    def test_uncompressed_G(self):
        data = serialize_point(G, compressed=False)
        assert len(data) == 65
        assert data[0] == 0x04

    def test_roundtrip_compressed(self):
        for k in [1, 2, 42, N - 1]:
            p = scalar_mul(k, G)
            data = serialize_point(p, compressed=True)
            assert parse_point(data) == p

    def test_roundtrip_uncompressed(self):
        for k in [1, 2, 42]:
            p = scalar_mul(k, G)
            data = serialize_point(p, compressed=False)
            assert parse_point(data) == p

    def test_off_curve_rejected(self):
        # x=5 has no corresponding y on secp256k1
        bad = b'\x02' + (5).to_bytes(32, 'big')
        with pytest.raises(ValueError):
            parse_point(bad)

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            parse_point(b'')


# ===========================================================================
# Part B — ECDSA (16 tests)
# ===========================================================================

DEMO_KEY = 0xc0ffee00badc0de1234567890abcdef1122334455667788990aabbccddeeff00
DEMO_PUB = scalar_mul(DEMO_KEY, G)


class TestECDSASign:
    def test_sign_verify(self):
        r, s = sign(DEMO_KEY, b"test message")
        assert verify(DEMO_PUB, b"test message", r, s)

    def test_deterministic(self):
        r1, s1 = sign(DEMO_KEY, b"hello")
        r2, s2 = sign(DEMO_KEY, b"hello")
        assert (r1, s1) == (r2, s2)

    def test_different_messages_different_sigs(self):
        r1, s1 = sign(DEMO_KEY, b"msg1")
        r2, s2 = sign(DEMO_KEY, b"msg2")
        assert (r1, s1) != (r2, s2)

    def test_low_s(self):
        r, s = sign(DEMO_KEY, b"low-s test")
        assert s <= N // 2

    def test_low_s_multiple_messages(self):
        for msg in [b"a", b"b", b"c", b"d", b"e"]:
            _, s = sign(DEMO_KEY, msg)
            assert s <= N // 2


class TestECDSAVerify:
    def test_reject_wrong_message(self):
        r, s = sign(DEMO_KEY, b"right")
        assert not verify(DEMO_PUB, b"wrong", r, s)

    def test_reject_wrong_key(self):
        r, s = sign(DEMO_KEY, b"msg")
        other_pub = scalar_mul(42, G)
        assert not verify(other_pub, b"msg", r, s)

    def test_malleability(self):
        """(r, n-s) also verifies — malleability is real."""
        r, s = sign(DEMO_KEY, b"malleable")
        s_neg = N - s
        assert verify(DEMO_PUB, b"malleable", r, s_neg)

    def test_reject_invalid_r(self):
        assert not verify(DEMO_PUB, b"x", 0, 1)
        assert not verify(DEMO_PUB, b"x", N, 1)

    def test_reject_invalid_s(self):
        assert not verify(DEMO_PUB, b"x", 1, 0)
        assert not verify(DEMO_PUB, b"x", 1, N)


class TestECDSARecovery:
    def test_recover_public_key(self):
        r, s = sign(DEMO_KEY, b"recover me")
        # Try both recovery flags
        for v in (0, 1):
            try:
                Q = recover_public_key(b"recover me", r, s, v)
                if Q == DEMO_PUB:
                    return  # success
            except Exception:
                pass
        pytest.fail("could not recover correct public key")


class TestNonceReuse:
    def test_attack_succeeds(self):
        """Recover the private key from two sigs with the same nonce."""
        msg1 = b"first message"
        msg2 = b"second message"
        z1 = _hash_message(msg1)
        k = _rfc6979_k(DEMO_KEY, z1)  # Reuse this nonce
        r1, s1 = sign(DEMO_KEY, msg1, nonce=k)
        r2, s2 = sign(DEMO_KEY, msg2, nonce=k)
        assert r1 == r2  # Same nonce → same r

        z1_val = _hash_message(msg1)
        z2_val = _hash_message(msg2)
        recovered = recover_private_key_from_reuse(z1_val, r1, s1, z2_val, r2, s2)
        assert recovered == DEMO_KEY

    def test_attack_with_low_s_both(self):
        """Attack works even when both signatures are low-s normalised."""
        msg1 = b"low-s msg 1"
        msg2 = b"low-s msg 2"
        z1 = _hash_message(msg1)
        k = _rfc6979_k(DEMO_KEY, z1)
        r1, s1 = sign(DEMO_KEY, msg1, nonce=k)
        r2, s2 = sign(DEMO_KEY, msg2, nonce=k)
        # Both are already low-s normalised by sign()
        assert s1 <= N // 2
        assert s2 <= N // 2

        z1_val = _hash_message(msg1)
        z2_val = _hash_message(msg2)
        recovered = recover_private_key_from_reuse(z1_val, r1, s1, z2_val, r2, s2)
        assert recovered == DEMO_KEY


# ===========================================================================
# Part C — HD wallets (20 tests)
# ===========================================================================

ABANDON_MNEMONIC = "abandon " * 11 + "about"


class TestBIP39:
    def test_seed_vector(self):
        """The 'abandon...about' mnemonic produces the published seed."""
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        assert seed.hex().startswith("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1")

    def test_seed_length(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        assert len(seed) == 64

    def test_passphrase_changes_seed(self):
        s1 = mnemonic_to_seed(ABANDON_MNEMONIC)
        s2 = mnemonic_to_seed(ABANDON_MNEMONIC, "password")
        assert s1 != s2

    def test_passphrase_trailing_space(self):
        s1 = mnemonic_to_seed(ABANDON_MNEMONIC, "correct horse")
        s2 = mnemonic_to_seed(ABANDON_MNEMONIC, "correct horse ")
        assert s1 != s2


class TestBIP32:
    def test_master_key_valid(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        key, cc = master_key_from_seed(seed)
        assert 1 <= key < N
        assert len(cc) == 32

    def test_path_parsing(self):
        indices = parse_path("m/44'/60'/0'/0/0")
        assert len(indices) == 5
        assert indices[0] == 44 + 0x80000000
        assert indices[1] == 60 + 0x80000000
        assert indices[2] == 0 + 0x80000000
        assert indices[3] == 0
        assert indices[4] == 0

    def test_hardened_child(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        key, cc = master_key_from_seed(seed)
        child_key, child_cc = derive_child_private(key, cc, 0x80000000 + 44)
        assert 1 <= child_key < N
        assert len(child_cc) == 32

    def test_normal_child(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        key, cc = master_key_from_seed(seed)
        child_key, child_cc = derive_child_private(key, cc, 0)
        assert 1 <= child_key < N

    def test_public_derivation_matches_private(self):
        """xpub-only derivation gives the same address as private derivation."""
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        master_key, master_cc = master_key_from_seed(seed)
        # Derive to m/44'/60'/0'/0 (the external chain)
        ext_key, ext_cc = derive_path_private(master_key, master_cc, "m/44'/60'/0'/0")
        ext_pub = scalar_mul(ext_key, G)
        # Private: derive child 0
        child_key, _ = derive_child_private(ext_key, ext_cc, 0)
        child_pub_priv = scalar_mul(child_key, G)
        # Public: derive child 0
        child_pub_xpub, _ = derive_child_public(ext_pub, ext_cc, 0)
        assert child_pub_priv == child_pub_xpub

    def test_hardened_public_raises(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        key, cc = master_key_from_seed(seed)
        pub = scalar_mul(key, G)
        with pytest.raises(ValueError):
            derive_child_public(pub, cc, 0x80000000)


class TestEthereumAddress:
    def test_first_address(self):
        addr, _ = derive_ethereum_address(ABANDON_MNEMONIC, "m/44'/60'/0'/0/0")
        assert addr == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"

    def test_second_address(self):
        addr, _ = derive_ethereum_address(ABANDON_MNEMONIC, "m/44'/60'/0'/0/1")
        assert addr == "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0"

    def test_third_address(self):
        addr, _ = derive_ethereum_address(ABANDON_MNEMONIC, "m/44'/60'/0'/0/2")
        assert addr == "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A"

    def test_passphrase_address(self):
        addr, _ = derive_ethereum_address(ABANDON_MNEMONIC, passphrase="correct horse")
        assert addr == "0xFf0Bdf99513306994d4aF9949BA7cfA60204D285"

    def test_passphrase_trailing_space_address(self):
        addr, _ = derive_ethereum_address(ABANDON_MNEMONIC, passphrase="correct horse ")
        assert addr == "0x67dA015b6A80F19822e5d270A7788F72f018a724"


class TestKeccak:
    def test_keccak_empty(self):
        """Keccak-256 of empty string — the canonical test."""
        h = keccak256(b"").hex()
        assert h == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

    def test_keccak_not_sha3(self):
        """Keccak-256 differs from SHA3-256."""
        k = keccak256(b"").hex()
        s = hashlib.sha3_256(b"").hexdigest()
        assert k != s


class TestEIP55:
    def test_all_lower(self):
        """All-lower address gets correct checksum."""
        addr = eip55_checksum("0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359")
        assert addr == "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"

    def test_vectors(self):
        """EIP-55 test vectors."""
        vectors = [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ]
        for v in vectors:
            assert eip55_checksum(v.lower()) == v


class TestParentKeyRecovery:
    def test_recovery(self):
        """Recover parent private key from xpub + one child private key."""
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        master_key, master_cc = master_key_from_seed(seed)
        # m/44'/60'/0'/0
        ext_key, ext_cc = derive_path_private(master_key, master_cc, "m/44'/60'/0'/0")
        ext_pub = scalar_mul(ext_key, G)
        # child at index 0
        child_key, _ = derive_child_private(ext_key, ext_cc, 0)
        # Attack
        recovered = recover_parent_private_key(ext_pub, ext_cc, child_key, 0)
        assert recovered == ext_key

    def test_recovery_different_index(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        master_key, master_cc = master_key_from_seed(seed)
        ext_key, ext_cc = derive_path_private(master_key, master_cc, "m/44'/60'/0'/0")
        ext_pub = scalar_mul(ext_key, G)
        child_key, _ = derive_child_private(ext_key, ext_cc, 5)
        recovered = recover_parent_private_key(ext_pub, ext_cc, child_key, 5)
        assert recovered == ext_key

    def test_hardened_recovery_raises(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC)
        master_key, master_cc = master_key_from_seed(seed)
        ext_key, ext_cc = derive_path_private(master_key, master_cc, "m/44'/60'/0'")
        ext_pub = scalar_mul(ext_key, G)
        child_key, _ = derive_child_private(ext_key, ext_cc, 0x80000000)
        with pytest.raises(ValueError):
            recover_parent_private_key(ext_pub, ext_cc, child_key, 0x80000000)


# ===========================================================================
# Part D — Post-quantum cost (4 tests)
# ===========================================================================

class TestPQC:
    def test_table_has_entries(self):
        table = comparison_table()
        assert len(table) >= 6

    def test_ecdsa_ratio_is_one(self):
        table = comparison_table()
        assert table[0]["ratio"] == pytest.approx(1.0)

    def test_pq_schemes_are_larger(self):
        table = comparison_table()
        for row in table:
            if row["pq_secure"]:
                assert row["ratio"] > 1.0

    def test_exposure_classification(self):
        assert EXPOSURE["p2pkh_unspent"] == "PROTECTED (for now)"
        assert EXPOSURE["p2pk"] == "EXPOSED"
        assert EXPOSURE["ethereum_any_active"] == "EXPOSED"
        assert EXPOSURE["reused_address"] == "EXPOSED"
        assert EXPOSURE["mempool_transaction"] == "EXPOSED"
