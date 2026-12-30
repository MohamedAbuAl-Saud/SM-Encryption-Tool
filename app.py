import io
import os

from flask import Flask, render_template, request, send_file

from tools_core import analysis, crypto, encoders, hashing

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


def truthy(value):
    return str(value).lower() in ("1", "true", "on", "yes")


@app.context_processor
def inject_nav():
    return {
        "pages": [
            ("index", "Overview"),
            ("base64_page", "Base64"),
            ("hex_page", "Hex"),
            ("hash_page", "Hashing"),
            ("crypto_page", "AES-256-GCM"),
            ("analyze_page", "Analyze"),
        ]
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/base64", methods=["GET", "POST"])
def base64_page():
    data = request.values
    mode = data.get("mode", "encode")
    text = data.get("text", "")
    urlsafe = truthy(data.get("urlsafe"))
    uploaded = request.files.get("file")
    result = ""
    error = ""
    meta = ""
    download = None
    if uploaded and uploaded.filename:
        raw = uploaded.read()
        if mode == "encode":
            result = encoders.encode_bytes(raw, urlsafe=urlsafe)
            meta = "{} bytes read from {}".format(len(raw), uploaded.filename)
        else:
            try:
                decoded = encoders.decode_bytes(raw.decode("ascii", "replace"))
            except encoders.EncodeError as exc:
                error = str(exc)
            else:
                download = (decoded, uploaded.filename + ".decoded")
                meta = "{} bytes decoded from {}".format(len(decoded), uploaded.filename)
    elif text:
        try:
            result = encoders.encode_text(text, urlsafe=urlsafe) if mode == "encode" else encoders.decode_text(text, urlsafe=urlsafe)
        except encoders.EncodeError as exc:
            error = str(exc)
    if download is not None:
        return send_file(io.BytesIO(download[0]), as_attachment=True, download_name=download[1])
    return render_template("base64.html", mode=mode, text=text, urlsafe=urlsafe, result=result, error=error, meta=meta)


@app.route("/hex", methods=["GET", "POST"])
def hex_page():
    data = request.values
    mode = data.get("mode", "encode")
    text = data.get("text", "")
    upper = truthy(data.get("upper"))
    result = ""
    error = ""
    if text:
        try:
            result = encoders.to_hex(text, upper=upper) if mode == "encode" else encoders.from_hex(text)
        except encoders.EncodeError as exc:
            error = str(exc)
    return render_template("hex.html", mode=mode, text=text, upper=upper, result=result, error=error)


@app.route("/hash", methods=["GET", "POST"])
def hash_page():
    data = request.values
    mode = data.get("mode", "sha")
    text = data.get("text", "")
    stored = data.get("stored", "")
    results = {}
    verdict = ""
    error = ""
    if text and mode == "sha":
        results = {
            "SHA-256": hashing.sha256_hex(text),
            "SHA-512": hashing.sha512_hex(text),
            "SHA-1": hashing.sha1_hex(text),
            "MD5": hashing.md5_hex(text),
        }
    elif text and mode == "argon2":
        try:
            results = {"Argon2id": hashing.argon2_hash(text)}
        except ValueError as exc:
            error = str(exc)
    elif mode == "verify" and stored:
        ok, reason = hashing.argon2_verify(stored.strip(), text)
        verdict = "match" if ok else reason
    return render_template("hash.html", mode=mode, text=text, stored=stored, results=results, verdict=verdict, error=error)


@app.route("/crypto", methods=["GET", "POST"])
def crypto_page():
    data = request.values
    mode = data.get("mode", "encrypt")
    text = data.get("text", "")
    passphrase = data.get("passphrase", "")
    kdf = data.get("kdf", "pbkdf2")
    result = ""
    error = ""
    if text and passphrase:
        try:
            result = crypto.encrypt(text, passphrase, kdf) if mode == "encrypt" else crypto.decrypt(text, passphrase)
        except crypto.CryptoError as exc:
            error = str(exc)
    elif text and not passphrase:
        error = "a passphrase is required"
    return render_template("crypto.html", mode=mode, text=text, passphrase=passphrase, kdf=kdf, result=result, error=error)


@app.route("/analyze", methods=["GET", "POST"])
def analyze_page():
    data = request.values
    mode = data.get("mode", "analyze")
    text = data.get("text", "")
    second = data.get("second", "")
    report = {}
    comparison = {}
    error = ""
    if text and mode == "analyze":
        report = analysis.analyze(text)
    elif mode == "compare" and (text or second):
        comparison = analysis.compare(text, second)
    return render_template("analyze.html", mode=mode, text=text, second=second, report=report, comparison=comparison, error=error)


@app.errorhandler(413)
def too_large(error):
    return render_template("base64.html", mode="encode", text="", urlsafe=False, result="", error="the uploaded file is larger than 16 MB", meta=""), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5099")), debug=False)
