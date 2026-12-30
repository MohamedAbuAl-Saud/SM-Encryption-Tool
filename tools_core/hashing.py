import hashlib

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, salt_len=16)


def sha256_hex(value):
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def sha512_hex(value):
    return hashlib.sha512((value or "").encode("utf-8")).hexdigest()


def sha1_hex(value):
    return hashlib.sha1((value or "").encode("utf-8")).hexdigest()


def md5_hex(value):
    return hashlib.md5((value or "").encode("utf-8")).hexdigest()


def hash_file(raw):
    return {
        "md5": hashlib.md5(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
    }


def argon2_hash(password):
    if not password:
        raise ValueError("password is required")
    return HASHER.hash(password)


def argon2_verify(stored, password):
    try:
        HASHER.verify(stored, password)
        return True, "match"
    except VerifyMismatchError:
        return False, "password does not match this hash"
    except (VerificationError, InvalidHashError):
        return False, "not a valid Argon2id hash"


def needs_rehash(stored):
    try:
        return HASHER.check_needs_rehash(stored)
    except (InvalidHashError, VerificationError):
        return False


def hmac_sha256(value, key):
    import hmac as hmac_module

    if not key:
        raise ValueError("a key is required for HMAC")
    return hmac_module.new(key.encode("utf-8"), (value or "").encode("utf-8"), hashlib.sha256).hexdigest()


def bcrypt_hash(password, rounds=12):
    import bcrypt as bcrypt_module

    if not password:
        raise ValueError("password is required")
    return bcrypt_module.hashpw(password.encode("utf-8"), bcrypt_module.gensalt(rounds=rounds)).decode("utf-8")


def bcrypt_verify(stored, password):
    import bcrypt as bcrypt_module

    try:
        matched = bcrypt_module.checkpw((password or "").encode("utf-8"), (stored or "").strip().encode("utf-8"))
    except ValueError:
        return False, "not a valid bcrypt hash"
    return (True, "match") if matched else (False, "password does not match this hash")
