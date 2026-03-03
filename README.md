# WojakCoin seed & private key converter

Convert between BIP39 seed phrases and WojakCoin (WJK) private keys (WIF) and addresses.

- **Seed → key**: BIP39 mnemonic → WIF + address at path `m/44'/20760'/0'/0/0`
- **WIF → address**: WojakCoin WIF → P2PKH address (starts with `W`)

Uses WojakCoin network constants: WIF prefix `0xc9`, P2PKH type `0x49`, BIP44 coin type `20760`.

## Install

```bash
cd wojakcoin-seed-key-converter
pip install -r requirements.txt
```

## Usage

**Seed phrase → WIF and address**

```bash
python cli.py seed2key "your twelve or twenty four word mnemonic here"
# Or without args to be prompted:
python cli.py seed2key
```

**WIF → address**

```bash
python cli.py wif2addr "YourWojakCoinWIF..."
python cli.py wifinfo "YourWojakCoinWIF..."
```

## As a library

```python
from wojakcoin_converter import seed_to_wojakcoin, wif_to_address

# Mnemonic -> WIF + address (first receiving key)
wif, address = seed_to_wojakcoin("abandon abandon ... about")
print(wif, address)

# WIF -> address
addr = wif_to_address("WIF_string...")
```

## Security

- Run offline when entering seeds or WIFs.
- Do not paste real seeds or keys into untrusted environments.
