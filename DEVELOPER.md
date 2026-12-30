# Developer guide

How the tool is built, file by file, and how to add an operation.

## The core idea

The app is one Flask service exposing 35 operations across five sections, presented as one page with one dropdown and two buttons. There is no database, no JavaScript and no build step.

The important design decision is the operation catalogue. Instead of a route and a template per algorithm, `tools_core/registry.py` holds a dictionary per section: each entry has an id, a label, the fields it needs, and a function that runs it. A second table, `FAMILIES`, pairs the operations into user facing choices: an `encrypt` operation and, when it exists, its `decrypt` inverse. The dropdown lists the families, the two buttons pick the side, and `index.html` renders whatever the selected operation declares. Adding an operation is one line in the catalogue plus the function behind it; adding a family is one line in `FAMILIES`.

## Files

### `app.py`

One route. `/` reads `family` and `action` from the query string or the form, resolves the operation through `family_operation`, runs it when there is input, and renders the page with the result in the output box. The operation only runs when the input box is not empty, so loading the page never produces a hash of the empty string. A `ValueError` from an operation becomes one line of red text under the output instead of a stack trace. `/tool/<group>` is kept as a redirect so old bookmarks still land somewhere useful. `SECRET_KEY` comes from the environment or a random value per start; nothing else is configurable and nothing is persisted.

### `tools_core/registry.py`

Two tables.

`GROUPS` is the operation catalogue. Each operation declares:

- `id` and `label`
- `fields`: which inputs to show (`text`, `second`, `stored`, `key`, `passphrase`, `shift`, `kdf`, `urlsafe`, `upper`)
- `run(values)`: a callable that takes the submitted values and returns a string, or a dictionary for structured results

`FAMILIES` is what the dropdown shows: one entry per user facing operation with an `encrypt` id and a `decrypt` id, or `None` when the operation has no inverse. `family_operation(family_id, action)` resolves the pair, which is how the two buttons map onto the catalogue, and `family_groups()` keeps the sections in order for the dropdown. A family with `decrypt: None` disables the Decrypt button.

### `tools_core/modern.py`

- `aes_gcm_encrypt` / `aes_gcm_decrypt`: AES-256-GCM with a key derived from the passphrase.
- `aes_cbc_encrypt` / `aes_cbc_decrypt`: AES-256-CBC with PKCS#7 padding plus an HMAC-SHA256 tag over salt, IV and ciphertext. The tag is verified before decryption, because CBC alone does not detect tampering.
- `chacha_encrypt` / `chacha_decrypt`: ChaCha20-Poly1305 in the same bundle format.
- `rsa_generate` / `rsa_encrypt` / `rsa_decrypt`: RSA-3072 with OAEP-SHA256.
- `derive_key`: PBKDF2-HMAC-SHA256 at 600,000 iterations, or scrypt with N=2^14.

Every ciphertext is a JSON bundle carrying the algorithm, the KDF, the salt, the nonce and the data, so decryption never has to guess parameters.

### `tools_core/hashing.py`

SHA-256, SHA-512, SHA-1 and MD5; Argon2id at 64 MiB and three passes with a verification helper that returns the reason for a failure; bcrypt at cost 12; HMAC-SHA256 with a key.

### `tools_core/classic.py`

Caesar, Vigenere, Atbash, ROT13, XOR in both directions, and Morse code. These handle mixed case and leave punctuation and spacing alone. They are for puzzles and teaching, and the section intro says so.

### `tools_core/encoding.py`

Base64 (standard and URL-safe), hex, binary (eight bits per byte) and URL percent-encoding.

### `tools_core/analysis.py`

`entropy` for Shannon entropy, `detect` for format sniffing (JWT, URL, hex, Base64, number, plain text), `analyze` for a full profile, and `compare` for a two value comparison with similarity.

### `templates/` and `static/`

`index.html` is the whole interface: the operation dropdown with its section headings, the Encrypt and Decrypt buttons, the options row that appears only for operations that use it, the input box, the read only output box and a table for the operations that return structured data. `static/style.css` is the entire design: one accent colour, one pixel borders, monospace for data and inputs, no gradients, no shadows, no icons. There is no JavaScript anywhere in the app.

### `tests/`

`test_tools.py` covers the older single purpose modules. `test_sections.py` covers every new operation: round trips for every classical cipher and encoding, wrong passphrase and tampering failures for AES-GCM, AES-CBC and ChaCha20-Poly1305, RSA key generation with decryption under the correct key and rejection under a different one, bcrypt and HMAC, plus a smoke test that walks the catalogue and asserts every operation is registered with valid fields.

### `legacy/`

The original shell script the project started from, kept unchanged.

## Adding an operation

1. Write the function in the matching module. Raise `ValueError` with a readable message for bad input.
2. Add an entry to `GROUPS` in `registry.py` with `id`, `label`, `fields` and `run`.
3. Add a test in `tests/test_sections.py`.
4. If the operation has an inverse, add both entries, then add one family in `FAMILIES` pointing at both so the two buttons cover it.
