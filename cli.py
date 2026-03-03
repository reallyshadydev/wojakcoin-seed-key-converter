#!/usr/bin/env python3
"""CLI for WojakCoin seed <-> private key converter."""

import argparse
import getpass
import sys

from wojakcoin_converter import (
    seed_to_wojakcoin,
    wif_to_address,
    wif_to_privkey,
    privkey_to_wif,
    pubkey_to_address,
    _pubkey_from_priv,
)


def cmd_seed_to_key(args):
    phrase = args.mnemonic or getpass.getpass("Enter BIP39 mnemonic (words): ")
    passphrase = args.passphrase or getpass.getpass("BIP39 passphrase (Enter for none): ")
    try:
        wif, address = seed_to_wojakcoin(phrase, passphrase)
        print("Path: m/44'/20760'/0'/0/0")
        print("WIF:  ", wif)
        print("Addr: ", address)
    except Exception as e:
        print("Error:", e, file=sys.stderr)
        sys.exit(1)


def cmd_wif_to_address(args):
    wif = args.wif or getpass.getpass("Enter WojakCoin WIF: ")
    try:
        addr = wif_to_address(wif)
        print("Address:", addr)
    except Exception as e:
        print("Error:", e, file=sys.stderr)
        sys.exit(1)


def cmd_wif_info(args):
    wif = args.wif or getpass.getpass("Enter WojakCoin WIF: ")
    try:
        priv, compressed = wif_to_privkey(wif)
        from wojakcoin_converter import _pubkey_from_priv, pubkey_to_address
        pub = _pubkey_from_priv(priv)
        addr = pubkey_to_address(pub)
        print("WIF (re-check):", privkey_to_wif(priv, compressed))
        print("Address:      ", addr)
        print("Compressed:   ", compressed)
    except Exception as e:
        print("Error:", e, file=sys.stderr)
        sys.exit(1)


def main():
    p = argparse.ArgumentParser(description="WojakCoin seed phrase and private key converter")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("seed2key", help="BIP39 mnemonic -> WIF + address (m/44'/20760'/0'/0/0)")
    s.add_argument("mnemonic", nargs="?", help="Mnemonic (or prompt)")
    s.add_argument("--passphrase", "-p", default="", help="BIP39 passphrase")
    s.set_defaults(func=cmd_seed_to_key)

    s = sub.add_parser("wif2addr", help="WIF private key -> WojakCoin address")
    s.add_argument("wif", nargs="?", help="WIF (or prompt)")
    s.set_defaults(func=cmd_wif_to_address)

    s = sub.add_parser("wifinfo", help="Show address and details for a WIF")
    s.add_argument("wif", nargs="?", help="WIF (or prompt)")
    s.set_defaults(func=cmd_wif_info)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
