# Lab 02 — Elliptic Curves, ECDSA, HD Wallets and Post-Quantum Cost

**Óbuda University · Introduction to Blockchain Programming**

**Student:** Mazen Damergi

## What it does

Implements the cryptographic layer of a blockchain from modular arithmetic upward:

- **Part A** — secp256k1 curve arithmetic: finite-field inversion, point addition/doubling, scalar multiplication (double-and-add + Montgomery ladder), SEC1 serialisation
- **Part B** — ECDSA: sign/verify, RFC 6979 deterministic nonces, low-s normalisation, public-key recovery, nonce-reuse attack
- **Part C** — BIP-32/39/44 HD wallets: mnemonic → seed → master key → child derivation → Ethereum addresses with EIP-55 checksum, parent-key recovery attack
- **Part D** — Post-quantum cost comparison: ECDSA vs Schnorr vs ML-DSA vs SLH-DSA vs FN-DSA

## Quick start

```bash
pip install -e ".[dev]"
pytest -v                           # 64 tests
python -m crypto_lab                # all demos
python -m crypto_lab curve          # Part A only
python -m crypto_lab ecdsa          # Part B only
python -m crypto_lab wallet         # Part C only
python -m crypto_lab pqc            # Part D only
```

## Test results

```
64 passed in ~5 seconds
```
