"""CLI entry point: uv run python -m crypto_lab [part]"""

import sys

from . import curve, ecdsa, hdwallet, pqc


def main():
    parts = sys.argv[1:]
    if not parts:
        parts = ["curve", "ecdsa", "wallet", "pqc"]

    for part in parts:
        if part == "curve":
            curve.demo()
        elif part == "ecdsa":
            ecdsa.demo()
        elif part == "wallet":
            hdwallet.demo()
        elif part == "pqc":
            pqc.demo()
        else:
            print(f"Unknown part: {part}")
            print("Usage: python -m crypto_lab [curve|ecdsa|wallet|pqc]")
            sys.exit(1)
        print()


if __name__ == "__main__":
    main()
