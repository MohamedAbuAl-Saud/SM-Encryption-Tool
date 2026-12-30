import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SALT_BYTES = 16
NONCE_BYTES = 12
IV_BYTES = 16
PBKDF2_ITERATIONS = 600000
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
RSA_KEY_SIZE = 3072


class ModernError(ValueError):
    pass


def derive_key(passphrase, salt, kdf="pbkdf2"):
    if not passphrase:
        raise ModernError("a passphrase is required")
    secret = passphrase.encode("utf-8")
    if kdf == "scrypt":
        return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(secret)
    if kdf == "pbkdf2":
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS).derive(secret)
    raise ModernError("unknown key derivation function: {}".format(kdf))


def pack(payload):
    return json.dumps(payload, separators=(",", ":"))


def unpack(bundle):
    try:
        payload = json.loads(bundle)
    except (TypeError, ValueError) as exc:
        raise ModernError("the ciphertext must be the JSON bundle produced by the encrypt step") from exc
    for key in ("salt", "data"):
        if key not in payload:
            raise ModernError("the bundle is missing {}".format(key))
    return payload


def aes_gcm_encrypt(text, passphrase, kdf="pbkdf2"):
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = derive_key(passphrase, salt, kdf)
    ciphertext = AESGCM(key).encrypt(nonce, text.encode("utf-8"), None)
    return pack({
        "alg": "AES-256-GCM", "kdf": kdf, "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(), "data": base64.b64encode(ciphertext).decode(),
    })


def aes_gcm_decrypt(bundle, passphrase):
    payload = unpack(bundle)
    if "nonce" not in payload:
        raise ModernError("the bundle is missing nonce")
    key = derive_key(passphrase, base64.b64decode(payload["salt"]), payload.get("kdf", "pbkdf2"))
    try:
        return AESGCM(key).decrypt(base64.b64decode(payload["nonce"]), base64.b64decode(payload["data"]), None).decode("utf-8")
    except InvalidTag as exc:
        raise ModernError("wrong passphrase or the ciphertext was modified") from exc


def aes_cbc_encrypt(text, passphrase, kdf="pbkdf2"):
    salt = os.urandom(SALT_BYTES)
    iv = os.urandom(IV_BYTES)
    key = derive_key(passphrase, salt, kdf)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(text.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    mac_source = salt + iv + ciphertext
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key + mac_source)
    return pack({
        "alg": "AES-256-CBC", "kdf": kdf, "salt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(), "data": base64.b64encode(ciphertext).decode(),
        "mac": base64.b64encode(digest.finalize()).decode(),
    })


def aes_cbc_decrypt(bundle, passphrase):
    payload = unpack(bundle)
    for key in ("iv", "mac"):
        if key not in payload:
            raise ModernError("the bundle is missing {}".format(key))
    salt = base64.b64decode(payload["salt"])
    iv = base64.b64decode(payload["iv"])
    ciphertext = base64.b64decode(payload["data"])
    key = derive_key(passphrase, salt, payload.get("kdf", "pbkdf2"))
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key + salt + iv + ciphertext)
    if digest.finalize() != base64.b64decode(payload["mac"]):
        raise ModernError("wrong passphrase or the ciphertext was modified")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")


def chacha_encrypt(text, passphrase, kdf="pbkdf2"):
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = derive_key(passphrase, salt, kdf)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, text.encode("utf-8"), None)
    return pack({
        "alg": "ChaCha20-Poly1305", "kdf": kdf, "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(), "data": base64.b64encode(ciphertext).decode(),
    })


def chacha_decrypt(bundle, passphrase):
    payload = unpack(bundle)
    if "nonce" not in payload:
        raise ModernError("the bundle is missing nonce")
    key = derive_key(passphrase, base64.b64decode(payload["salt"]), payload.get("kdf", "pbkdf2"))
    try:
        return ChaCha20Poly1305(key).decrypt(base64.b64decode(payload["nonce"]), base64.b64decode(payload["data"]), None).decode("utf-8")
    except InvalidTag as exc:
        raise ModernError("wrong passphrase or the ciphertext was modified") from exc


def rsa_generate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def rsa_encrypt(text, public_pem):
    try:
        key = serialization.load_pem_public_key((public_pem or "").encode())
    except (ValueError, TypeError) as exc:
        raise ModernError("that is not a valid PEM public key") from exc
    ciphertext = key.encrypt(text.encode("utf-8"), asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return base64.b64encode(ciphertext).decode()


def rsa_decrypt(bundle, private_pem):
    try:
        key = serialization.load_pem_private_key((private_pem or "").encode(), password=None)
    except (ValueError, TypeError) as exc:
        raise ModernError("that is not a valid PEM private key") from exc
    try:
        ciphertext = base64.b64decode("".join((bundle or "").split()))
    except ValueError as exc:
        raise ModernError("the ciphertext must be Base64 produced by the RSA step") from exc
    try:
        return key.decrypt(ciphertext, asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode("utf-8")
    except ValueError as exc:
        raise ModernError("decryption failed, wrong key or the ciphertext was modified") from exc
