import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes

SALT_BYTES = 16
NONCE_BYTES = 12
PBKDF2_ITERATIONS = 600000
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
VERSION = 1


class CryptoError(ValueError):
    pass


def derive_key(passphrase, salt, kdf="pbkdf2"):
    if not passphrase:
        raise CryptoError("passphrase is required")
    secret = passphrase.encode("utf-8")
    if kdf == "scrypt":
        function = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
        return function.derive(secret)
    if kdf == "pbkdf2":
        function = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
        return function.derive(secret)
    raise CryptoError("unknown key derivation function: {}".format(kdf))


def encrypt(plaintext, passphrase, kdf="pbkdf2"):
    if plaintext is None:
        raise CryptoError("nothing to encrypt")
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = derive_key(passphrase, salt, kdf)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    bundle = {
        "v": VERSION,
        "alg": "AES-256-GCM",
        "kdf": kdf,
        "iterations": PBKDF2_ITERATIONS if kdf == "pbkdf2" else SCRYPT_N,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "data": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(bundle, separators=(",", ":"))


def decrypt(bundle, passphrase):
    try:
        payload = json.loads(bundle)
    except (TypeError, ValueError) as exc:
        raise CryptoError("the ciphertext must be the JSON bundle produced by the encrypt step") from exc
    try:
        salt = base64.b64decode(payload["salt"])
        nonce = base64.b64decode(payload["nonce"])
        ciphertext = base64.b64decode(payload["data"])
        kdf = payload.get("kdf", "pbkdf2")
    except (KeyError, TypeError, ValueError) as exc:
        raise CryptoError("the bundle is missing salt, nonce or data") from exc
    key = derive_key(passphrase, salt, kdf)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
    except InvalidTag as exc:
        raise CryptoError("wrong passphrase or the ciphertext was modified") from exc
    except UnicodeDecodeError:
        raise CryptoError("decrypted bytes are not UTF-8 text")
