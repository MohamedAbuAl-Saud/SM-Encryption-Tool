import base64

import pytest

from tools_core import analysis, crypto, encoders, hashing


def test_base64_round_trip_text():
    encoded = encoders.encode_text("hello Base64")
    assert encoders.decode_text(encoded) == "hello Base64"


def test_base64_urlsafe_differs_and_decodes():
    standard = encoders.encode_text("subjects?_d=1", urlsafe=False)
    safe = encoders.encode_text("subjects?_d=1", urlsafe=True)
    assert standard != safe
    assert encoders.decode_text(safe, urlsafe=True) == "subjects?_d=1"


def test_base64_decode_tolerates_whitespace_and_missing_padding():
    encoded = base64.b64encode(b"hello world").decode().rstrip("=")
    assert encoders.decode_text(encoded) == "hello world"
    assert encoders.decode_text(" aGVs\nbG8= ") == "hello"


def test_base64_decode_rejects_garbage():
    with pytest.raises(encoders.EncodeError):
        encoders.decode_text("!!!not base64!!!")


def test_base64_file_bytes_round_trip():
    raw = bytes(range(256))
    encoded = encoders.encode_bytes(raw)
    assert encoders.decode_bytes(encoded) == raw


def test_hex_round_trip_and_upper():
    assert encoders.to_hex("AB") == "4142"
    assert encoders.to_hex("AB", upper=True) == "4142"
    assert encoders.from_hex("4142") == "AB"
    assert encoders.from_hex("0x41 0x42") == "AB"
    with pytest.raises(encoders.EncodeError):
        encoders.from_hex("zz")


def test_hashes_match_known_vectors():
    assert hashing.sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hashing.sha512_hex("abc").startswith("ddaf35a193617aba")
    assert hashing.md5_hex("abc") == "900150983cd24fb0d6963f7d28e17f72"
    assert hashing.sha1_hex("abc") == "a9993e364706816aba3e25717850c26c9cd0d89d"


def test_argon2_hash_and_verify():
    stored = hashing.argon2_hash("correct horse battery staple")
    assert stored.startswith("$argon2id$")
    assert hashing.argon2_verify(stored, "correct horse battery staple") == (True, "match")
    ok, reason = hashing.argon2_verify(stored, "wrong")
    assert ok is False
    assert "does not match" in reason


def test_argon2_verify_rejects_non_hash():
    ok, reason = hashing.argon2_verify("not-a-hash", "x")
    assert ok is False
    assert "not a valid" in reason


def test_aes_gcm_round_trip_pbkdf2():
    bundle = crypto.encrypt("top secret", "passphrase", "pbkdf2")
    assert crypto.decrypt(bundle, "passphrase") == "top secret"


def test_aes_gcm_round_trip_scrypt():
    bundle = crypto.encrypt("top secret", "passphrase", "scrypt")
    assert crypto.decrypt(bundle, "passphrase") == "top secret"


def test_aes_gcm_wrong_passphrase_fails():
    bundle = crypto.encrypt("top secret", "passphrase", "pbkdf2")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(bundle, "wrong")


def test_aes_gcm_tampered_bundle_fails():
    bundle = crypto.encrypt("top secret", "passphrase", "pbkdf2")
    tampered = bundle.replace('"data":"', '"data":"A')
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(tampered, "passphrase")


def test_each_encryption_uses_a_fresh_salt_and_nonce():
    first = crypto.encrypt("same", "pass", "pbkdf2")
    second = crypto.encrypt("same", "pass", "pbkdf2")
    assert first != second


def test_analysis_detects_formats():
    assert analysis.detect("48656c6c6f") == "hex"
    assert analysis.detect("aGVsbG8gd29ybGQ=") == "base64"
    assert analysis.detect("https://example.com/a") == "url"
    assert analysis.detect("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc") == "jwt"
    assert analysis.detect("just words here") == "plain text"


def test_analysis_entropy_and_compare():
    low = analysis.analyze("aaaaaaaaaaaaaaaa")
    high = analysis.analyze("a8Fk2LmQ9zXr4TbV")
    assert high["entropy"] > low["entropy"]
    result = analysis.compare("hello", "hello")
    assert result["equal"] is True
    assert result["similarity"] == 100.0
    partial = analysis.compare("hello", "hallo")
    assert partial["equal"] is False
    assert 0 < partial["similarity"] < 100
