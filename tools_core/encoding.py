from urllib.parse import quote, unquote

from .encoders import EncodeError, decode_text, encode_text, from_hex, to_hex


class EncodingError(ValueError):
    pass


def to_binary(value):
    return " ".join(format(byte, "08b") for byte in (value or "").encode("utf-8"))


def from_binary(value):
    cleaned = (value or "").replace(" ", "").replace("\n", "")
    if not cleaned:
        return ""
    if len(cleaned) % 8 or any(char not in "01" for char in cleaned):
        raise EncodingError("binary input must be groups of eight 0 or 1 digits")
    raw = bytes(int(cleaned[index:index + 8], 2) for index in range(0, len(cleaned), 8))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.hex()


def url_encode(value):
    return quote(value or "", safe="")


def url_decode(value):
    return unquote(value or "")


def base64_encode(value, urlsafe=False):
    return encode_text(value, urlsafe=urlsafe)


def base64_decode(value, urlsafe=False):
    try:
        return decode_text(value, urlsafe=urlsafe)
    except EncodeError as exc:
        raise EncodingError(str(exc)) from exc


def hex_encode(value, upper=False):
    return to_hex(value or "", upper=upper)


def hex_decode(value):
    try:
        return from_hex(value)
    except EncodeError as exc:
        raise EncodingError(str(exc)) from exc
