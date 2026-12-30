import base64
import binascii

BASE64_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")
HEX_ALPHABET = set("0123456789abcdefABCDEF")


class EncodeError(ValueError):
    pass


def encode_text(value, urlsafe=False):
    if value is None:
        return ""
    raw = value.encode("utf-8")
    return (base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)).decode("ascii")


def decode_text(value, urlsafe=False):
    if not value:
        return ""
    cleaned = "".join(value.split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        if urlsafe:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=False)
    except (binascii.Error, ValueError) as exc:
        raise EncodeError("not valid Base64: {}".format(exc)) from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def encode_bytes(raw, urlsafe=False):
    return (base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)).decode("ascii")


def decode_bytes(value):
    cleaned = "".join((value or "").split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), validate=False)
    except (binascii.Error, ValueError) as exc:
        raise EncodeError("not valid Base64: {}".format(exc)) from exc


def to_hex(value, upper=False):
    text = value.encode("utf-8").hex()
    return text.upper() if upper else text


def from_hex(value):
    cleaned = "".join((value or "").split()).replace("0x", "")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise EncodeError("not valid hex: {}".format(exc)) from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def looks_like_base64(value):
    cleaned = "".join((value or "").split())
    if len(cleaned) < 4 or any(char not in BASE64_ALPHABET for char in cleaned):
        return False
    try:
        base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)
        return True
    except (binascii.Error, ValueError):
        return False


def looks_like_hex(value):
    cleaned = "".join((value or "").split())
    if len(cleaned) < 2 or len(cleaned) % 2 or any(char not in HEX_ALPHABET for char in cleaned):
        return False
    return True
