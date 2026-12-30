ALPHABET = "abcdefghijklmnopqrstuvwxyz"
MORSE = {
    "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.",
    "h": "....", "i": "..", "j": ".---", "k": "-.-", "l": ".-..", "m": "--", "n": "-.",
    "o": "---", "p": ".--.", "q": "--.-", "r": ".-.", "s": "...", "t": "-", "u": "..-",
    "v": "...-", "w": ".--", "x": "-..-", "y": "-.--", "z": "--..", "0": "-----",
    "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
    "7": "--...", "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "!": "-.-.--", "/": "-..-.", ":": "---...", "=": "-...-", "+": ".-.-.", "-": "-....-",
    "@": ".--.-.", "'": ".----.", "(": "-.--.", ")": "-.--.-", "\"": ".-..-.",
}
MORSE_REVERSE = {value: key for key, value in MORSE.items()}


class ClassicError(ValueError):
    pass


def caesar(value, shift, decode=False):
    offset = int(shift) % 26
    if decode:
        offset = -offset
    output = []
    for char in value or "":
        if char.isalpha():
            base = ord("a") if char.islower() else ord("A")
            output.append(chr((ord(char) - base + offset) % 26 + base))
        else:
            output.append(char)
    return "".join(output)


def vigenere(value, key, decode=False):
    clean_key = "".join(char for char in (key or "").lower() if char in ALPHABET)
    if not clean_key:
        raise ClassicError("a key with at least one letter is required")
    output = []
    index = 0
    for char in value or "":
        if char.isalpha():
            shift = ALPHABET.index(clean_key[index % len(clean_key)])
            if decode:
                shift = -shift
            base = ord("a") if char.islower() else ord("A")
            output.append(chr((ord(char) - base + shift) % 26 + base))
            index += 1
        else:
            output.append(char)
    return "".join(output)


def atbash(value):
    output = []
    for char in value or "":
        if char.isalpha():
            base = ord("a") if char.islower() else ord("A")
            output.append(chr(base + 25 - (ord(char) - base)))
        else:
            output.append(char)
    return "".join(output)


def rot13(value):
    return caesar(value, 13)


def xor(value, key):
    if not key:
        raise ClassicError("a key is required for XOR")
    data = (value or "").encode("utf-8")
    key_bytes = key.encode("utf-8")
    return bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(data)).hex()


def xor_hex(value, key):
    if not key:
        raise ClassicError("a key is required for XOR")
    try:
        data = bytes.fromhex("".join((value or "").split()))
    except ValueError as exc:
        raise ClassicError("the ciphertext must be hex produced by the XOR step") from exc
    key_bytes = key.encode("utf-8")
    raw = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(data))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.hex()


def to_morse(value):
    parts = []
    for char in (value or "").lower():
        if char == " ":
            parts.append("/")
        elif char in MORSE:
            parts.append(MORSE[char])
    return " ".join(parts)


def from_morse(value):
    output = []
    for token in (value or "").split():
        if token == "/":
            output.append(" ")
        elif token in MORSE_REVERSE:
            output.append(MORSE_REVERSE[token])
        else:
            raise ClassicError("unknown Morse token: {}".format(token))
    return "".join(output)
