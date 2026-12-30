import math
import re
from collections import Counter
from difflib import SequenceMatcher

from .encoders import looks_like_base64, looks_like_hex

URL_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$")
JWT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 3)


def detect(value):
    text = (value or "").strip()
    if not text:
        return "empty"
    if JWT_PATTERN.match(text):
        return "jwt"
    if URL_PATTERN.match(text):
        return "url"
    if looks_like_hex(text) and len(text) >= 8:
        return "hex"
    if looks_like_base64(text) and len(text) >= 8:
        return "base64"
    if text.isdigit():
        return "number"
    return "plain text"


def analyze(value):
    text = value or ""
    stripped = text.strip()
    guessed = detect(stripped)
    result = {
        "length": len(text),
        "bytes": len(text.encode("utf-8")),
        "lines": len(text.splitlines()) or (1 if text else 0),
        "entropy": entropy(text),
        "guessed_format": guessed,
        "has_spaces": " " in stripped,
        "has_upper": any(char.isupper() for char in text),
        "has_lower": any(char.islower() for char in text),
        "has_digits": any(char.isdigit() for char in text),
        "has_symbols": any(not char.isalnum() and not char.isspace() for char in text),
        "notes": [],
    }
    if result["entropy"] > 4.5 and result["length"] >= 20:
        result["notes"].append("high entropy for its length, consistent with encoded or encrypted data or a random key")
    if guessed == "base64":
        result["notes"].append("looks like Base64, the decode tab will accept it directly")
    if guessed == "hex":
        result["notes"].append("looks like hex, the hex tab will decode it directly")
    if guessed == "jwt":
        result["notes"].append("looks like a JWT: three Base64URL segments separated by dots")
    if len(stripped) != len(text):
        result["notes"].append("leading or trailing whitespace is present and will be dropped by most decoders")
    return result


def compare(first, second):
    left = first or ""
    right = second or ""
    ratio = SequenceMatcher(None, left, right).ratio()
    return {
        "equal": left == right,
        "equal_ignoring_case": left.lower() == right.lower(),
        "similarity": round(ratio * 100, 2),
        "first_length": len(left),
        "second_length": len(right),
        "length_delta": len(left) - len(right),
        "first_entropy": entropy(left),
        "second_entropy": entropy(right),
    }
