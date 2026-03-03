#!/usr/bin/env python3
"""
WojakCoin (WJK) seed phrase <-> private key converter.

- Seed to key: BIP39 mnemonic -> WIF + address (path m/44'/20760'/0'/0/0).
- Key to address: WIF private key -> WojakCoin address.

Constants: WIF 0xc9, P2PKH 0x49, BIP44 coin type 20760.
"""

import hashlib
import struct
import hmac as hmac_lib
from typing import Tuple

WIF_PREFIX = 0xC9
ADDRTYPE_P2PKH = 0x49
BIP44_COIN_TYPE = 20760
BIP32_PRIME = 0x80000000

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(BASE58_ALPHABET[r])
    for c in b:
        if c == 0:
            out.append(BASE58_ALPHABET[0])
        else:
            break
    return "".join(reversed(out))


def _base58_decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + BASE58_ALPHABET.index(c)
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


def base58check_encode(payload: bytes) -> str:
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return _base58_encode(payload + digest[:4])


def base58check_decode(s: str) -> bytes:
    raw = _base58_decode(s)
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("Invalid base58 checksum")
    return payload


def seed_from_mnemonic(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39 mnemonic + optional passphrase -> 64-byte seed."""
    from mnemonic import Mnemonic
    mnemo = Mnemonic("english")
    if not mnemo.check(mnemonic):
        raise ValueError("Invalid BIP39 mnemonic (checksum failed)")
    return mnemo.to_seed(mnemonic, passphrase=passphrase)


def _hmac_sha512(key: bytes, data: bytes) -> bytes:
    return hmac_lib.new(key, data, hashlib.sha512).digest()


def _bip32_master_from_seed(seed: bytes) -> Tuple[bytes, bytes]:
    """Return (master_privkey_32, master_chaincode_32)."""
    from ecdsa import SECP256k1
    I = _hmac_sha512(b"Bitcoin seed", seed)
    secret = I[:32]
    chain_code = I[32:]
    n = SECP256k1.order
    secret_int = int.from_bytes(secret, "big")
    if secret_int == 0 or secret_int >= n:
        raise ValueError("Invalid master key (out of range)")
    return secret, chain_code


def _bip32_ckd_priv(parent_priv: bytes, parent_chain: bytes, index: int) -> Tuple[bytes, bytes]:
    """Child key derivation. index is 32-bit; use BIP32_PRIME for hardened."""
    from ecdsa import SigningKey, SECP256k1
    n = SECP256k1.order
    sk = SigningKey.from_string(parent_priv, curve=SECP256k1)
    pub = sk.get_verifying_key()
    pub_compressed = _pubkey_compressed(pub)
    index_bytes = struct.pack(">I", index)
    hardened = (index & BIP32_PRIME) != 0
    if hardened:
        data = b"\x00" + parent_priv + index_bytes
    else:
        data = pub_compressed + index_bytes
    I = _hmac_sha512(parent_chain, data)
    il = int.from_bytes(I[:32], "big")
    child_priv_int = (il + int.from_bytes(parent_priv, "big")) % n
    if il >= n or child_priv_int == 0:
        raise ValueError("Invalid child key derivation")
    child_priv = child_priv_int.to_bytes(32, "big")
    return child_priv, I[32:]


def _pubkey_compressed(verifying_key) -> bytes:
    from ecdsa import SECP256k1
    x = verifying_key.pubkey.point.x()
    y = verifying_key.pubkey.point.y()
    prefix = b"\x02" if (y % 2 == 0) else b"\x03"
    return prefix + x.to_bytes(32, "big")


def _pubkey_from_priv(privkey: bytes) -> bytes:
    from ecdsa import SigningKey, SECP256k1
    sk = SigningKey.from_string(privkey, curve=SECP256k1)
    return _pubkey_compressed(sk.get_verifying_key())


def _hash160(data: bytes) -> bytes:
    try:
        h = hashlib.sha256(data).digest()
        return hashlib.new("ripemd160", h).digest()
    except ValueError:
        from Crypto.Hash import RIPEMD160
        h = hashlib.sha256(data).digest()
        return RIPEMD160.new(h).digest()


def derive_wojakcoin_key_from_seed(seed: bytes) -> Tuple[bytes, bytes]:
    """Derive first WojakCoin key at m/44'/20760'/0'/0/0."""
    indices = [
        44 | BIP32_PRIME,
        BIP44_COIN_TYPE | BIP32_PRIME,
        0 | BIP32_PRIME,
        0,
        0,
    ]
    priv, chain = _bip32_master_from_seed(seed)
    for idx in indices:
        priv, chain = _bip32_ckd_priv(priv, chain, idx)
    return priv, chain


def privkey_to_wif(privkey: bytes, compressed: bool = True) -> str:
    """Encode 32-byte private key as WojakCoin WIF."""
    payload = bytes([WIF_PREFIX]) + privkey
    if compressed:
        payload += b"\x01"
    return base58check_encode(payload)


def wif_to_privkey(wif: str) -> Tuple[bytes, bool]:
    """Decode WojakCoin WIF. Returns (privkey_32, compressed)."""
    raw = base58check_decode(wif)
    if raw[0] != WIF_PREFIX:
        raise ValueError("Not a WojakCoin WIF (wrong prefix)")
    if len(raw) == 34 and raw[-1] == 0x01:
        return raw[1:33], True
    if len(raw) == 33:
        return raw[1:33], False
    raise ValueError("Invalid WIF length")


def pubkey_to_address(pubkey: bytes) -> str:
    """WojakCoin P2PKH address from compressed 33-byte public key."""
    h160 = _hash160(pubkey)
    return base58check_encode(bytes([ADDRTYPE_P2PKH]) + h160)


def seed_to_wojakcoin(phrase: str, passphrase: str = "") -> Tuple[str, str]:
    """
    BIP39 mnemonic -> WojakCoin WIF and address for m/44'/20760'/0'/0/0.
    Returns (wif, address).
    """
    seed = seed_from_mnemonic(phrase.strip(), passphrase)
    priv, _ = derive_wojakcoin_key_from_seed(seed)
    pub = _pubkey_from_priv(priv)
    wif = privkey_to_wif(priv, compressed=True)
    addr = pubkey_to_address(pub)
    return wif, addr


def wif_to_address(wif: str) -> str:
    """WIF private key -> WojakCoin address."""
    priv, _ = wif_to_privkey(wif)
    pub = _pubkey_from_priv(priv)
    return pubkey_to_address(pub)
