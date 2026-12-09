"""
Part D — Post-quantum cost comparison.

Sizes and throughput comparison across ECDSA, Schnorr and NIST PQC standards.
"""

from __future__ import annotations

from typing import List, Dict


# ---------------------------------------------------------------------------
# Size data (bytes)
# ---------------------------------------------------------------------------

# Base transaction overhead: version(4) + flag(1) + vin_count(1) + prevout(36)
# + sequence(4) + vout_count(1) + value(8) + scriptPubKey_len(1) + locktime(4)
# = 60 bytes overhead
TX_OVERHEAD = 60

SCHEMES = [
    {
        "name": "ECDSA (secp256k1)",
        "pq_secure": False,
        "pk_bytes": 33,     # compressed
        "sig_bytes": 72,    # DER max (typically 71-72)
        "extra_script": 50, # scriptSig / witness discount
    },
    {
        "name": "Schnorr (BIP-340)",
        "pq_secure": False,
        "pk_bytes": 32,     # x-only
        "sig_bytes": 64,    # fixed
        "extra_script": 50,
    },
    {
        "name": "ML-DSA-44",
        "pq_secure": True,
        "pk_bytes": 1312,
        "sig_bytes": 2420,
        "extra_script": 50,
    },
    {
        "name": "ML-DSA-65",
        "pq_secure": True,
        "pk_bytes": 1952,
        "sig_bytes": 3309,
        "extra_script": 50,
    },
    {
        "name": "SLH-DSA-128s",
        "pq_secure": True,
        "pk_bytes": 32,
        "sig_bytes": 7856,
        "extra_script": 50,
    },
    {
        "name": "FN-DSA-512",
        "pq_secure": True,
        "pk_bytes": 897,
        "sig_bytes": 666,
        "extra_script": 50,
    },
]


def compute_tx_size(scheme: dict) -> int:
    """Estimate a single-input single-output transaction size."""
    return TX_OVERHEAD + scheme["pk_bytes"] + scheme["sig_bytes"] + scheme["extra_script"]


def compute_tps(tx_size: int, block_size: int = 1_000_000, block_time: int = 600) -> float:
    """Transactions per second given block size and time."""
    txs_per_block = block_size / tx_size
    return txs_per_block / block_time


def comparison_table() -> List[Dict]:
    """Build the full comparison table."""
    ecdsa_size = compute_tx_size(SCHEMES[0])
    results = []

    for scheme in SCHEMES:
        tx_size = compute_tx_size(scheme)
        tps = compute_tps(tx_size)
        ratio = tx_size / ecdsa_size
        results.append({
            "name": scheme["name"],
            "pq_secure": scheme["pq_secure"],
            "pk_bytes": scheme["pk_bytes"],
            "sig_bytes": scheme["sig_bytes"],
            "tx_bytes": tx_size,
            "ratio": ratio,
            "tps": tps,
        })
    return results


# ---------------------------------------------------------------------------
# Exposure classification
# ---------------------------------------------------------------------------

EXPOSURE = {
    "p2pkh_unspent": "PROTECTED (for now)",
    "p2pk": "EXPOSED",
    "reused_address": "EXPOSED",
    "mempool_transaction": "EXPOSED",
    "ethereum_any_active": "EXPOSED",
}

EXPOSURE_EXPLANATIONS = {
    "p2pkh_unspent": "Only HASH160(pubkey) is on-chain; the public key is not revealed until spending.",
    "p2pk": "The public key is directly in the scriptPubKey — always exposed.",
    "reused_address": "The public key was revealed in a previous spend from the same address.",
    "mempool_transaction": "The public key is in the transaction (witness/scriptSig) while it awaits confirmation.",
    "ethereum_any_active": "Every Ethereum account that has ever transacted exposes its public key via ecrecover.",
}


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def demo() -> None:
    """Run Part D demonstrations."""
    print("=" * 60)
    print("Part D — Post-quantum cost comparison")
    print("=" * 60)
    print()

    table = comparison_table()
    print(f"{'Scheme':<22} {'PQ':>3} {'pk(B)':>7} {'sig(B)':>7} {'tx(B)':>7} {'×ECDSA':>7} {'tps':>7}")
    print("-" * 70)
    for row in table:
        pq = "yes" if row["pq_secure"] else " "
        print(f"{row['name']:<22} {pq:>3} {row['pk_bytes']:>7} {row['sig_bytes']:>7}"
              f" {row['tx_bytes']:>7} {row['ratio']:>6.1f}× {row['tps']:>7.2f}")

    print()
    print("Exposure classification:")
    print("-" * 50)
    for key, status in EXPOSURE.items():
        print(f"  {key:<25} → {status}")
