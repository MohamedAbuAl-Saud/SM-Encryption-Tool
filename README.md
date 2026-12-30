# Encryption & Decryption Tool

A self-hosted web tool for every encoding and crypto chore in one place: modern authenticated encryption, password hashing, the classical ciphers, transport encodings and string analysis. Thirty-five operations, each one working in both directions where that makes sense, all running on the server you control.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Flask](https://img.shields.io/badge/flask-3.x-black)
![License](https://img.shields.io/badge/license-MIT-green)

## Why this exists

Online encoder and hash sites see everything you paste into them. This is one Flask app you run yourself: the data stays on your host, the crypto uses a real library instead of a hand rolled implementation, and the page needs no JavaScript at all.

## Sections and operations

Every operation below sits in one dropdown on a single page. The Encrypt button runs the operation that takes plaintext, the Decrypt button runs its inverse where one exists.

### Modern encryption

| Operation | What it does |
| --- | --- |
| AES-256-GCM | Authenticated encryption with a passphrase, PBKDF2-HMAC-SHA256 at 600,000 iterations or scrypt (N=2^14), fresh 16 byte salt and 12 byte nonce per message |
| AES-256-CBC | Classic block cipher mode with PKCS#7 padding plus an HMAC-SHA256 tag over the ciphertext, so tampering is detected before decryption |
| ChaCha20-Poly1305 | The AEAD used where AES hardware acceleration is missing, same key derivation and bundle format |
| RSA-3072 | Key pair generation, OAEP-SHA256 encryption with the public key, decryption with the private key |

Every ciphertext is a self describing JSON bundle, so a message encrypted today can be decrypted later without guessing parameters:

```json
{"alg":"AES-256-GCM","kdf":"pbkdf2","salt":"…","nonce":"…","data":"…"}
```

### Hashing

SHA-256, SHA-512, SHA-1 and MD5 digests; Argon2id password hashing (64 MiB, three passes) with a verification mode; bcrypt with cost 12 and verification; HMAC-SHA256 with a key.

### Classical ciphers

Caesar with any shift, Vigenère with a keyword, Atbash, ROT13, and XOR in both directions (hex in, text out). These are for puzzles, teaching and CTFs. None of them protect anything.

### Encoding

Base64 (standard or URL-safe), hex, binary, URL percent-encoding and Morse code, each in both directions.

### Analysis

Format detection (Base64, hex, URL, JWT, number, plain text), Shannon entropy, character classes, and a two value comparison with similarity and entropy side by side.

## Screenshots

The empty tool: pick the operation, type in the input box.

![Empty tool](docs/screenshots/tool-empty.png)

AES-256-GCM encryption of a message with a passphrase, the JSON bundle in the output box:

![After encryption](docs/screenshots/tool-encrypt.png)

The same bundle decrypted back to the original text:

![After decryption](docs/screenshots/tool-decrypt.png)

## Installation

```bash
git clone https://github.com/MohamedAbuAl-Saud/SM-Encryption-Tool.git
cd SM-Encryption-Tool
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

The app listens on `http://127.0.0.1:5099`. Set `PORT` to change the port and `SECRET_KEY` to pin the Flask session key:

```bash
PORT=8080 SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" python app.py
```

## Usage

Pick the operation from the dropdown, type or paste into the input box, press **Encrypt** or **Decrypt**, and copy the result out of the output box. Options appear only for the operations that need them: passphrase and key derivation for the modern ciphers, a key for RSA, HMAC, Vigenere and XOR, a stored hash for the two verification operations, a shift for Caesar, the URL-safe flag for Base64.

Digests, HMAC, key generation and the analysis operations have no inverse, so the Decrypt button stays disabled while they are selected rather than failing after the click.

The form is a plain GET form, so every operation is also reachable with query parameters and easy to script:

```bash
curl -s "http://127.0.0.1:5099/?family=aes-gcm&action=encrypt&text=hello&passphrase=demo&kdf=pbkdf2"
curl -s "http://127.0.0.1:5099/?family=base64&action=encrypt&text=hello&urlsafe=1"
curl -s "http://127.0.0.1:5099/?family=inspect&action=encrypt&text=aGVsbG8="
```

The dropdown value is the `family`, the button is `action` (`encrypt` or `decrypt`), and the rest are the fields of that operation:

| Section | `family` values |
| --- | --- |
| Modern encryption | `aes-gcm`, `aes-cbc`, `chacha`, `rsa`, `rsa-keypair` |
| Hashing | `sha`, `argon2`, `bcrypt`, `hmac` |
| Classical ciphers | `caesar`, `vigenere`, `atbash`, `rot13`, `xor` |
| Encoding | `base64`, `hex`, `binary`, `url`, `morse` |
| Analysis | `inspect`, `compare` |

## Security notes

- The app is meant for a trusted network. Put it behind a reverse proxy with TLS and authentication before exposing it.
- Nothing is written to disk and no key, passphrase or plaintext is logged.
- AES-CBC in this tool always carries an HMAC-SHA256 tag; a wrong passphrase and a modified ciphertext both fail before any plaintext is returned.
- RSA is used with OAEP-SHA256, and the key pair is generated in the page and shown to you only, never stored.
- Encryption is only as strong as the passphrase. Use a long one.

## Project layout

```
app.py                 the single route that runs the selected operation
tools_core/
  registry.py          the operation catalogue that drives the UI
  modern.py            AES-GCM, AES-CBC, ChaCha20-Poly1305, RSA
  hashing.py           SHA family, Argon2id, bcrypt, HMAC
  classic.py           Caesar, Vigenere, Atbash, ROT13, XOR, Morse
  encoding.py          Base64, hex, binary, URL encoding
  analysis.py          entropy, format detection, comparison
templates/index.html   the whole page: dropdown, buttons, input, output
static/style.css       the entire design, no JavaScript
tests/                 unit tests for every module and every operation
legacy/                the original shell script this project started from
```

## Tests

```bash
python3 -m pytest tests -v
```

Thirty-three tests cover the encoders, the classical ciphers, every modern cipher round trip, wrong passphrase and tampering failures, RSA key generation and decryption with the wrong key, bcrypt and HMAC, and a smoke test that runs every registered operation.

## Legacy

The repository started life as a small bash script for Base64 text encryption. It is kept unchanged in `legacy/encryption-DF.sh` for reference; this Flask app replaces it.

## License

MIT, see [LICENSE](LICENSE).

## Author

Mohamed Abu Al-Saud Izzat
Telegram: @A_Y_TR

## Copyright

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.
