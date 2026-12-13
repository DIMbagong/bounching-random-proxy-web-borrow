"""Encrypted local vault for proxy credentials.

Proxies with authentication are stored encrypted on disk instead of plain text
in a proxy list. PBKDF2-HMAC-SHA256 derives the key from a passphrase; the
payload is sealed with AES-GCM when the ``cryptography`` package is present,
otherwise with a stdlib construction (HMAC-SHA256 counter keystream +
HMAC-SHA256 tag, encrypt-then-MAC) so the tool works everywhere.

File layout: a JSON envelope with magic, version, algorithm, salt, nonce and
base64 ciphertext - never the plaintext password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from .loader import parse_proxy_lines

MAGIC = "BOUNCER-VAULT"
VERSION = 1
ITERATIONS = 390_000


def _derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, ITERATIONS, dklen=32)


def _aes_gcm_encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key).encrypt(nonce, data, MAGIC.encode())


def _aes_gcm_decrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key).decrypt(nonce, data, MAGIC.encode())


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _std_encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
    mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()
    cipher = bytes(a ^ b for a, b in zip(data, _keystream(enc_key, nonce, len(data))))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    return cipher + tag


def _std_decrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()
    cipher, tag = data[:-32], data[-32:]
    if not hmac.compare_digest(tag, hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()):
        raise ValueError("vault: wrong passphrase or corrupted file")
    enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
    return bytes(a ^ b for a, b in zip(cipher, _keystream(enc_key, nonce, len(cipher))))


def _has_cryptography() -> bool:
    try:
        import cryptography  # noqa: F401

        return True
    except ImportError:
        return False


def save_vault(path: str | Path, proxies, passphrase: str) -> int:
    """Encrypt proxies (with credentials) to ``path``. Returns how many were saved."""
    lines = [f"{proxy.url};{proxy.country}" if proxy.country else proxy.url for proxy in proxies]
    plaintext = json.dumps(lines).encode()
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive(passphrase, salt)
    if _has_cryptography():
        algorithm, ciphertext = "AES-256-GCM", _aes_gcm_encrypt(key, nonce, plaintext)
    else:
        algorithm, ciphertext = "PBKDF2-HMAC-SHA256+HMAC-CTR", _std_encrypt(key, nonce, plaintext)
    envelope = {
        "magic": MAGIC,
        "version": VERSION,
        "algorithm": algorithm,
        "iterations": ITERATIONS,
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "data": base64.b64encode(ciphertext).decode(),
    }
    Path(path).expanduser().write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return len(lines)


def load_vault(path: str | Path, passphrase: str) -> list:
    """Decrypt a vault and return parsed proxies. Raises ValueError on a bad passphrase."""
    envelope = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if envelope.get("magic") != MAGIC:
        raise ValueError("not a bouncer vault file")
    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    data = base64.b64decode(envelope["data"])
    key = _derive(passphrase, salt)
    if envelope["algorithm"] == "AES-256-GCM":
        try:
            plaintext = _aes_gcm_decrypt(key, nonce, data)
        except Exception as exc:  # cryptography raises InvalidTag
            raise ValueError("vault: wrong passphrase or corrupted file") from exc
    else:
        plaintext = _std_decrypt(key, nonce, data)
    return parse_proxy_lines(json.loads(plaintext.decode()), skip_invalid=True)
