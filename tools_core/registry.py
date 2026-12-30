from . import analysis, classic, encoding, hashing, modern


def _run(function, *names):
    def runner(values):
        arguments = []
        for name in names:
            value = values.get(name, "")
            if name == "shift":
                try:
                    value = int(value or 0)
                except ValueError as exc:
                    raise ValueError("the shift must be a whole number") from exc
            arguments.append(value)
        return function(*arguments)

    return runner


GROUPS = {
    "modern": {
        "title": "Modern encryption",
        "intro": "Authenticated and block cipher encryption with real key derivation, plus RSA key generation.",
        "ops": [
            {"id": "gcm-encrypt", "label": "AES-256-GCM encrypt", "fields": ["text", "passphrase", "kdf"], "run": _run(modern.aes_gcm_encrypt, "text", "passphrase", "kdf")},
            {"id": "gcm-decrypt", "label": "AES-256-GCM decrypt", "fields": ["text", "passphrase"], "run": _run(modern.aes_gcm_decrypt, "text", "passphrase")},
            {"id": "cbc-encrypt", "label": "AES-256-CBC encrypt", "fields": ["text", "passphrase", "kdf"], "run": _run(modern.aes_cbc_encrypt, "text", "passphrase", "kdf")},
            {"id": "cbc-decrypt", "label": "AES-256-CBC decrypt", "fields": ["text", "passphrase"], "run": _run(modern.aes_cbc_decrypt, "text", "passphrase")},
            {"id": "chacha-encrypt", "label": "ChaCha20-Poly1305 encrypt", "fields": ["text", "passphrase", "kdf"], "run": _run(modern.chacha_encrypt, "text", "passphrase", "kdf")},
            {"id": "chacha-decrypt", "label": "ChaCha20-Poly1305 decrypt", "fields": ["text", "passphrase"], "run": _run(modern.chacha_decrypt, "text", "passphrase")},
            {"id": "rsa-generate", "label": "RSA-3072 generate key pair", "fields": [], "run": lambda values: "\n".join(modern.rsa_generate())},
            {"id": "rsa-encrypt", "label": "RSA encrypt (public key)", "fields": ["text", "key"], "run": _run(modern.rsa_encrypt, "text", "key")},
            {"id": "rsa-decrypt", "label": "RSA decrypt (private key)", "fields": ["text", "stored"], "run": _run(modern.rsa_decrypt, "text", "stored")},
        ],
    },
    "hash": {
        "title": "Hashing",
        "intro": "Fast digests for integrity, slow password hashes, and keyed MACs for authenticity.",
        "ops": [
            {"id": "sha", "label": "SHA-256 / SHA-512 / SHA-1 / MD5", "fields": ["text"], "run": lambda values: "\n".join([
                "SHA-256  " + hashing.sha256_hex(values.get("text", "")),
                "SHA-512  " + hashing.sha512_hex(values.get("text", "")),
                "SHA-1    " + hashing.sha1_hex(values.get("text", "")),
                "MD5      " + hashing.md5_hex(values.get("text", "")),
            ])},
            {"id": "argon2", "label": "Argon2id hash", "fields": ["text"], "run": _run(hashing.argon2_hash, "text")},
            {"id": "argon2-verify", "label": "Argon2id verify", "fields": ["text", "stored"], "run": lambda values: hashing.argon2_verify(values.get("stored", ""), values.get("text", ""))[1]},
            {"id": "bcrypt", "label": "bcrypt hash", "fields": ["text"], "run": _run(hashing.bcrypt_hash, "text")},
            {"id": "bcrypt-verify", "label": "bcrypt verify", "fields": ["text", "stored"], "run": lambda values: hashing.bcrypt_verify(values.get("stored", ""), values.get("text", ""))[1]},
            {"id": "hmac", "label": "HMAC-SHA256", "fields": ["text", "key"], "run": _run(hashing.hmac_sha256, "text", "key")},
        ],
    },
    "classic": {
        "title": "Classical ciphers",
        "intro": "The historic ciphers, useful for puzzles, teaching and CTFs. None of them are secure.",
        "ops": [
            {"id": "caesar-encode", "label": "Caesar shift", "fields": ["text", "shift"], "run": _run(classic.caesar, "text", "shift")},
            {"id": "caesar-decode", "label": "Caesar unshift", "fields": ["text", "shift"], "run": lambda values: classic.caesar(values.get("text", ""), values.get("shift", "0"), decode=True)},
            {"id": "vigenere-encode", "label": "Vigenere encrypt", "fields": ["text", "key"], "run": _run(classic.vigenere, "text", "key")},
            {"id": "vigenere-decode", "label": "Vigenere decrypt", "fields": ["text", "key"], "run": lambda values: classic.vigenere(values.get("text", ""), values.get("key", ""), decode=True)},
            {"id": "atbash", "label": "Atbash", "fields": ["text"], "run": _run(classic.atbash, "text")},
            {"id": "rot13", "label": "ROT13", "fields": ["text"], "run": _run(classic.rot13, "text")},
            {"id": "xor", "label": "XOR encrypt to hex", "fields": ["text", "key"], "run": _run(classic.xor, "text", "key")},
            {"id": "xor-decode", "label": "XOR decrypt from hex", "fields": ["text", "key"], "run": _run(classic.xor_hex, "text", "key")},
        ],
    },
    "encoding": {
        "title": "Encoding",
        "intro": "Transport encodings. They hide nothing, they only change the representation.",
        "ops": [
            {"id": "base64-encode", "label": "Base64 encode", "fields": ["text", "urlsafe"], "run": lambda values: encoding.base64_encode(values.get("text", ""), bool(values.get("urlsafe")))},
            {"id": "base64-decode", "label": "Base64 decode", "fields": ["text", "urlsafe"], "run": lambda values: encoding.base64_decode(values.get("text", ""), bool(values.get("urlsafe")))},
            {"id": "hex-encode", "label": "Hex encode", "fields": ["text", "upper"], "run": lambda values: encoding.hex_encode(values.get("text", ""), bool(values.get("upper")))},
            {"id": "hex-decode", "label": "Hex decode", "fields": ["text"], "run": _run(encoding.hex_decode, "text")},
            {"id": "binary-encode", "label": "Binary encode", "fields": ["text"], "run": _run(encoding.to_binary, "text")},
            {"id": "binary-decode", "label": "Binary decode", "fields": ["text"], "run": _run(encoding.from_binary, "text")},
            {"id": "url-encode", "label": "URL encode", "fields": ["text"], "run": _run(encoding.url_encode, "text")},
            {"id": "url-decode", "label": "URL decode", "fields": ["text"], "run": _run(encoding.url_decode, "text")},
            {"id": "morse-encode", "label": "Morse encode", "fields": ["text"], "run": _run(classic.to_morse, "text")},
            {"id": "morse-decode", "label": "Morse decode", "fields": ["text"], "run": _run(classic.from_morse, "text")},
        ],
    },
    "analysis": {
        "title": "Analysis",
        "intro": "Work out what a string is before you trust it, and compare two values side by side.",
        "ops": [
            {"id": "inspect", "label": "Inspect one value", "fields": ["text"], "run": lambda values: analysis.analyze(values.get("text", ""))},
            {"id": "compare", "label": "Compare two values", "fields": ["text", "second"], "run": lambda values: analysis.compare(values.get("text", ""), values.get("second", ""))},
        ],
    },
}


def group_spec(name):
    return GROUPS.get(name)


def operation(name, op_id):
    spec = GROUPS.get(name)
    if not spec:
        return None, None
    for op in spec["ops"]:
        if op["id"] == op_id:
            return spec, op
    return spec, spec["ops"][0]


def run_operation(op, values):
    return op["run"](values)


FAMILIES = [
    {"id": "aes-gcm", "label": "AES-256-GCM", "section": "Modern encryption", "encrypt": "gcm-encrypt", "decrypt": "gcm-decrypt"},
    {"id": "aes-cbc", "label": "AES-256-CBC", "section": "Modern encryption", "encrypt": "cbc-encrypt", "decrypt": "cbc-decrypt"},
    {"id": "chacha", "label": "ChaCha20-Poly1305", "section": "Modern encryption", "encrypt": "chacha-encrypt", "decrypt": "chacha-decrypt"},
    {"id": "rsa", "label": "RSA-3072", "section": "Modern encryption", "encrypt": "rsa-encrypt", "decrypt": "rsa-decrypt"},
    {"id": "rsa-keypair", "label": "RSA key pair", "section": "Modern encryption", "encrypt": "rsa-generate", "decrypt": None},
    {"id": "sha", "label": "SHA digests", "section": "Hashing", "encrypt": "sha", "decrypt": None},
    {"id": "argon2", "label": "Argon2id", "section": "Hashing", "encrypt": "argon2", "decrypt": "argon2-verify"},
    {"id": "bcrypt", "label": "bcrypt", "section": "Hashing", "encrypt": "bcrypt", "decrypt": "bcrypt-verify"},
    {"id": "hmac", "label": "HMAC-SHA256", "section": "Hashing", "encrypt": "hmac", "decrypt": None},
    {"id": "caesar", "label": "Caesar", "section": "Classical ciphers", "encrypt": "caesar-encode", "decrypt": "caesar-decode"},
    {"id": "vigenere", "label": "Vigenere", "section": "Classical ciphers", "encrypt": "vigenere-encode", "decrypt": "vigenere-decode"},
    {"id": "atbash", "label": "Atbash", "section": "Classical ciphers", "encrypt": "atbash", "decrypt": "atbash"},
    {"id": "rot13", "label": "ROT13", "section": "Classical ciphers", "encrypt": "rot13", "decrypt": "rot13"},
    {"id": "xor", "label": "XOR", "section": "Classical ciphers", "encrypt": "xor", "decrypt": "xor-decode"},
    {"id": "base64", "label": "Base64", "section": "Encoding", "encrypt": "base64-encode", "decrypt": "base64-decode"},
    {"id": "hex", "label": "Hex", "section": "Encoding", "encrypt": "hex-encode", "decrypt": "hex-decode"},
    {"id": "binary", "label": "Binary", "section": "Encoding", "encrypt": "binary-encode", "decrypt": "binary-decode"},
    {"id": "url", "label": "URL encoding", "section": "Encoding", "encrypt": "url-encode", "decrypt": "url-decode"},
    {"id": "morse", "label": "Morse", "section": "Encoding", "encrypt": "morse-encode", "decrypt": "morse-decode"},
    {"id": "inspect", "label": "Analyze a value", "section": "Analysis", "encrypt": "inspect", "decrypt": None},
    {"id": "compare", "label": "Compare two values", "section": "Analysis", "encrypt": "compare", "decrypt": None},
]


def family(family_id):
    for item in FAMILIES:
        if item["id"] == family_id:
            return item
    return FAMILIES[0]


def family_operation(family_id, action):
    item = family(family_id)
    op_id = item.get(action)
    if not op_id:
        return item, None
    group = None
    for name, spec in GROUPS.items():
        for op in spec["ops"]:
            if op["id"] == op_id:
                group = name
                return item, op
    return item, None


def family_groups():
    sections = []
    for item in FAMILIES:
        if not sections or sections[-1][0] != item["section"]:
            sections.append((item["section"], []))
        sections[-1][1].append(item)
    return sections
