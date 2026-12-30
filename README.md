# Base64-SM

A self-hosted web toolkit for the encoding and crypto chores that come up every day: Base64 and hex conversion for text and files, SHA digests, Argon2id password hashing and verification, AES-256-GCM encryption with a passphrase, and a string analyzer that tells you what you are looking at before you decode it.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Flask](https://img.shields.io/badge/flask-3.x-black)
![License](https://img.shields.io/badge/license-MIT-green)

## Why this exists

Most online Base64 and hash tools send whatever you paste to someone else's server. This one is a single Flask app you run yourself: the data stays on the host, the crypto is done with a real library rather than a hand rolled implementation, and every page works without JavaScript.

## Features

- **Base64**: encode and decode text or whole files, standard or URL-safe alphabet, whitespace and missing padding handled, decoded files returned as a download.
- **Hex**: text to hexadecimal and back, upper or lower case, `0x` prefixes and whitespace tolerated.
- **Hashing**: SHA-256, SHA-512, SHA-1 and MD5 digests for any input, plus Argon2id password hashing (64 MiB, three passes) and a verification page that explains why a check failed.
- **AES-256-GCM**: authenticated encryption with a passphrase, PBKDF2-HMAC-SHA256 at 600,000 iterations or scrypt (N=2^14), a fresh 16 byte salt and 12 byte nonce per message, and a self describing JSON bundle so a ciphertext can be decrypted later without guessing parameters.
- **Analyze**: format detection (Base64, hex, URL, JWT, number, plain text), Shannon entropy, character classes, and a two string comparison with similarity and entropy side by side.
- **Server rendered**: no JavaScript, no build step, works on a phone.
- **Tested**: 16 unit tests covering the encoders, the hash vectors, Argon2id round trips, AES-GCM round trips, wrong passphrase and tampering, format detection and comparison.

## Screenshots

Overview:

![Overview](docs/screenshots/overview.png)

Base64 encoding of a URL-safe payload:

![Base64](docs/screenshots/base64.png)

Argon2id password hashing:

![Hashing](docs/screenshots/hash.png)

AES-256-GCM encryption with a passphrase:

![Encryption](docs/screenshots/crypto.png)

Analyzing an encoded string:

![Analyze](docs/screenshots/analyze.png)

## Installation

```bash
git clone https://github.com/MohamedAbuAl-Saud/Base64-SM.git
cd Base64-SM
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

Every page is also addressable with query parameters, which makes the tool scriptable and easy to bookmark:

```bash
curl -s "http://127.0.0.1:5099/base64?mode=encode&text=hello%20world&urlsafe=1"
curl -s "http://127.0.0.1:5099/hash?mode=sha&text=hello"
curl -s "http://127.0.0.1:5099/analyze?mode=analyze&text=aGVsbG8gd29ybGQ="
```

| Page | What it does | Parameters |
| --- | --- | --- |
| `/base64` | Encode or decode text and files | `mode=encode\|decode`, `text`, `urlsafe=1`, `file` |
| `/hex` | Text to hex and back | `mode`, `text`, `upper=1` |
| `/hash` | SHA family digests, Argon2id hash and verify | `mode=sha\|argon2\|verify`, `text`, `stored` |
| `/crypto` | AES-256-GCM encrypt and decrypt | `mode=encrypt\|decrypt`, `text`, `passphrase`, `kdf=pbkdf2\|scrypt` |
| `/analyze` | Inspect one string or compare two | `mode=analyze\|compare`, `text`, `second` |

### The ciphertext bundle

Encryption returns a JSON object, Base64 inside, that carries everything needed to decrypt except the passphrase:

```json
{"v":1,"alg":"AES-256-GCM","kdf":"pbkdf2","iterations":600000,
 "salt":"…","nonce":"…","data":"…"}
```

Decrypt with the same passphrase and KDF. A wrong passphrase and a modified ciphertext fail the same way, because GCM authenticates the ciphertext before it returns anything.

## Security notes

- The app is meant for a trusted network. Put it behind a reverse proxy with TLS and authentication before exposing it.
- Nothing is written to disk: uploads are processed in memory and downloads are streamed back.
- Uploads are capped at 16 MB by the Flask configuration.
- Passwords are never stored by this app. The Argon2id page shows a hash you can copy into your own store, and the verify page checks a hash you already have.
- Encryption is only as strong as the passphrase. Use a long one.

## Project layout

```
app.py               routes for every page
tools_core/
  encoders.py        Base64, URL-safe Base64, hex, format sniffing
  hashing.py         SHA family, Argon2id hash and verify
  crypto.py          AES-256-GCM with PBKDF2 or scrypt
  analysis.py        entropy, format detection, comparison
templates/           server rendered pages
static/style.css     responsive layout
tests/               unit tests for every module
legacy/              the original shell script this project started from
```

## Tests

```bash
python3 -m pytest tests -v
```

## Legacy

The repository started life as a small bash script for Base64 text encryption. It is kept unchanged in `legacy/encryption-DF.sh` for reference; the Flask app replaces it.

## License

MIT, see [LICENSE](LICENSE).
