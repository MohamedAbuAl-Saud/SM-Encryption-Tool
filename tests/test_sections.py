import pytest

from tools_core import classic, encoding, hashing, modern, registry


def test_caesar_round_trip():
    encoded = classic.caesar("Attack at dawn", 5)
    assert encoded == "Fyyfhp fy ifbs"
    assert classic.caesar(encoded, 5, decode=True) == "Attack at dawn"


def test_vigenere_round_trip():
    encoded = classic.vigenere("Attack at dawn", "lemon")
    assert encoded == "Lxfopv ef rnhr"
    assert classic.vigenere(encoded, "lemon", decode=True) == "Attack at dawn"
    with pytest.raises(classic.ClassicError):
        classic.vigenere("abc", "123")


def test_atbash_and_rot13():
    assert classic.atbash("abcxyz") == "zyxcba"
    assert classic.rot13("Hello") == "Uryyb"
    assert classic.rot13(classic.rot13("Hello")) == "Hello"


def test_xor_round_trip():
    encoded = classic.xor("secret message", "k3y")
    assert classic.xor_hex(encoded, "k3y") == "secret message"
    with pytest.raises(classic.ClassicError):
        classic.xor_hex("zz", "k3y")


def test_morse_round_trip():
    encoded = classic.to_morse("sos 123")
    assert encoded == "... --- ... / .---- ..--- ...--"
    assert classic.from_morse(encoded) == "sos 123"
    with pytest.raises(classic.ClassicError):
        classic.from_morse("... --- ......")


def test_binary_round_trip():
    assert encoding.to_binary("Hi") == "01001000 01101001"
    assert encoding.from_binary("01001000 01101001") == "Hi"
    with pytest.raises(encoding.EncodingError):
        encoding.from_binary("0101")


def test_url_and_hex_and_base64():
    assert encoding.url_encode("a b&c") == "a%20b%26c"
    assert encoding.url_decode("a%20b%26c") == "a b&c"
    assert encoding.hex_decode(encoding.hex_encode("Hi")) == "Hi"
    assert encoding.base64_decode(encoding.base64_encode("Hi")) == "Hi"


def test_aes_gcm_and_cbc_round_trip():
    for encrypt, decrypt in ((modern.aes_gcm_encrypt, modern.aes_gcm_decrypt), (modern.aes_cbc_encrypt, modern.aes_cbc_decrypt)):
        bundle = encrypt("meet me at nine", "correct horse")
        assert decrypt(bundle, "correct horse") == "meet me at nine"
        with pytest.raises(modern.ModernError):
            decrypt(bundle, "wrong")


def test_chacha_round_trip_and_tamper():
    bundle = modern.chacha_encrypt("meet me at nine", "passphrase")
    assert modern.chacha_decrypt(bundle, "passphrase") == "meet me at nine"
    with pytest.raises(modern.ModernError):
        modern.chacha_decrypt(bundle.replace('"data":"', '"data":"A'), "passphrase")


def test_cbc_detects_tampering():
    bundle = modern.aes_cbc_encrypt("payload", "passphrase")
    tampered = bundle.replace('"data":"', '"data":"AA')
    with pytest.raises(modern.ModernError):
        modern.aes_cbc_decrypt(tampered, "passphrase")


def test_rsa_keygen_encrypt_decrypt():
    private_pem, public_pem = modern.rsa_generate()
    assert private_pem.startswith("-----BEGIN PRIVATE KEY-----")
    assert public_pem.startswith("-----BEGIN PUBLIC KEY-----")
    ciphertext = modern.rsa_encrypt("short secret", public_pem)
    assert modern.rsa_decrypt(ciphertext, private_pem) == "short secret"
    other_private, _ = modern.rsa_generate()
    with pytest.raises(modern.ModernError):
        modern.rsa_decrypt(ciphertext, other_private)


def test_bcrypt_and_hmac():
    stored = hashing.bcrypt_hash("hunter2")
    assert stored.startswith("$2b$")
    assert hashing.bcrypt_verify(stored, "hunter2")[0] is True
    assert hashing.bcrypt_verify(stored, "wrong")[0] is False
    assert hashing.hmac_sha256("The quick brown fox jumps over the lazy dog", "key") == "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"


SAMPLE_VALUES = {
    "text": "Attack at dawn",
    "second": "Attack at dusk",
    "stored": "",
    "key": "lemon",
    "passphrase": "correct horse",
    "shift": "3",
    "kdf": "pbkdf2",
}


def test_every_operation_is_registered_with_a_callable():
    for name, spec in registry.GROUPS.items():
        assert spec["ops"], name
        for op in spec["ops"]:
            assert callable(op["run"])
            assert op["id"] and op["label"]
            for field in op["fields"]:
                assert field in {"text", "second", "stored", "key", "passphrase", "shift", "kdf", "urlsafe", "upper"}


def test_encryption_operations_run_end_to_end():
    values = dict(SAMPLE_VALUES)
    for encrypt_id, decrypt_id in (("gcm-encrypt", "gcm-decrypt"), ("cbc-encrypt", "cbc-decrypt"), ("chacha-encrypt", "chacha-decrypt")):
        _, encrypt_op = registry.operation("modern", encrypt_id)
        bundle = registry.run_operation(encrypt_op, values)
        decrypt_values = dict(values, text=bundle)
        _, decrypt_op = registry.operation("modern", decrypt_id)
        assert registry.run_operation(decrypt_op, decrypt_values) == "Attack at dawn"


def test_classic_and_encoding_operations_are_reversible():
    pairs = [
        ("classic", "caesar-encode", "caesar-decode"),
        ("classic", "vigenere-encode", "vigenere-decode"),
        ("classic", "xor", "xor-decode"),
        ("encoding", "base64-encode", "base64-decode"),
        ("encoding", "hex-encode", "hex-decode"),
        ("encoding", "binary-encode", "binary-decode"),
        ("encoding", "url-encode", "url-decode"),
        ("encoding", "morse-encode", "morse-decode"),
    ]
    values = dict(SAMPLE_VALUES, text="attack at dawn 42")
    for group, forward, backward in pairs:
        _, forward_op = registry.operation(group, forward)
        encoded = registry.run_operation(forward_op, values)
        _, backward_op = registry.operation(group, backward)
        assert registry.run_operation(backward_op, dict(values, text=encoded)).lower() == "attack at dawn 42"


def test_analysis_operations_return_dicts():
    _, inspect_op = registry.operation("analysis", "inspect")
    report = registry.run_operation(inspect_op, {"text": "aGVsbG8gd29ybGQ="})
    assert report["guessed_format"] == "base64"
    _, compare_op = registry.operation("analysis", "compare")
    comparison = registry.run_operation(compare_op, {"text": "abc", "second": "abc"})
    assert comparison["equal"] is True


def test_hash_operations_produce_values():
    _, sha_op = registry.operation("hash", "sha")
    output = registry.run_operation(sha_op, {"text": "abc"})
    assert "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in output
    _, hmac_op = registry.operation("hash", "hmac")
    assert len(registry.run_operation(hmac_op, {"text": "abc", "key": "k"})) == 64
