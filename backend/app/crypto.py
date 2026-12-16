"""Application secrets: encryption at rest (AES-256-GCM) and keyed integrity (HMAC-SHA256).

One master key (AMLG_SECRET_KEY, 32+ random bytes, base64) is the root. Purpose-specific
sub-keys are derived from it (HKDF-style HMAC), so the TOTP-encryption key, the transaction
signing key and the audit-chain key are all different.

Where the key comes from, in order: AMLG_SECRET_KEY (environment / secrets manager),
AMLG_SECRET_KEY_FILE (a file outside the database folder, owner-only), then - development only -
secret.key next to the database. Real banking mode requires one of the first two. A key is never
generated when encrypted data or audit entries already exist (they would become unreadable).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger("amlg")

_master: bytes | None = None
_source: str = "unset"
_location: str | None = None


def init_key(env_value: str | None, key_file: Path, allow_generate: bool, *, label: str = "file",
             require_private: bool = False) -> str:
    """Load the master key. Returns where it came from: 'env', 'file' (AMLG_SECRET_KEY_FILE) or
    'file-next-to-db' (development fallback). A key is generated only when allowed AND no data
    depends on a key yet (the caller decides `allow_generate` from the database content)."""
    global _master, _source, _location
    if env_value:
        raw = base64.urlsafe_b64decode(env_value + "=" * (-len(env_value) % 4))
        if len(raw) < 32:
            raise RuntimeError("AMLG_SECRET_KEY must decode to at least 32 bytes.")
        _master, _source, _location = raw, "env", None
        return _source
    if key_file.exists():
        from . import fileperm
        fileperm.restrict_file(key_file)
        private, detail = fileperm.is_private(key_file)
        if not private:
            if require_private:
                raise RuntimeError(f"The key file {key_file} is readable by other accounts ({detail}). Fix its permissions.")
            log.warning("The key file %s is not private (%s).", key_file, detail)
        raw = base64.urlsafe_b64decode(key_file.read_text().strip())
        if len(raw) < 32:
            raise RuntimeError(f"The key file {key_file} does not hold a 32-byte key.")
        _master, _source, _location = raw, label, str(key_file)
        return _source
    if not allow_generate:
        raise RuntimeError(f"No encryption key found (AMLG_SECRET_KEY, or the key file {key_file}). A new key is NOT "
                           "generated because existing encrypted data and the audit chain depend on the current key: "
                           "restore the key file or set AMLG_SECRET_KEY.")
    key_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = secrets.token_bytes(32)
    fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(base64.urlsafe_b64encode(raw).decode())
    from . import fileperm
    fileperm.restrict_file(key_file)
    log.warning("Generated a development secret key at %s. Set AMLG_SECRET_KEY or AMLG_SECRET_KEY_FILE in production.", key_file)
    _master, _source, _location = raw, label, str(key_file)
    return _source


def key_location() -> str | None:
    return _location


def fingerprint() -> str:
    """Non-secret identifier of the loaded key (to compare two copies without revealing either)."""
    return hmac.new(_master or b"", b"amlg-key-fingerprint", hashlib.sha256).hexdigest()[:16]


def key_source() -> str:
    return _source


def _sub(label: str) -> bytes:
    if _master is None:
        raise RuntimeError("Secret key not initialised.")
    return hmac.new(_master, b"amlg-subkey:" + label.encode(), hashlib.sha256).digest()


# ---------------------------------------------------------------- encryption at rest

def encrypt(plaintext: str, purpose: str, aad: str = "") -> str:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_sub(f"enc:{purpose}")).encrypt(nonce, plaintext.encode(), aad.encode())
    return "v1:" + base64.urlsafe_b64encode(nonce + ct).decode()


FILE_MAGIC = b"AMLGF1"


def encrypt_bytes(data: bytes, purpose: str, aad: str = "") -> bytes:
    """Binary variant for files (identity documents): MAGIC | nonce | AES-256-GCM ciphertext."""
    nonce = secrets.token_bytes(12)
    return FILE_MAGIC + nonce + AESGCM(_sub(f"enc:{purpose}")).encrypt(nonce, data, aad.encode())


def decrypt_bytes(blob: bytes, purpose: str, aad: str = "") -> bytes:
    if not blob.startswith(FILE_MAGIC):
        raise ValueError("not an encrypted platform file")
    body = blob[len(FILE_MAGIC):]
    return AESGCM(_sub(f"enc:{purpose}")).decrypt(body[:12], body[12:], aad.encode())


def decrypt(token: str, purpose: str, aad: str = "") -> str:
    if not token or not token.startswith("v1:"):
        raise ValueError("Unsupported ciphertext format.")
    blob = base64.urlsafe_b64decode(token[3:])
    return AESGCM(_sub(f"enc:{purpose}")).decrypt(blob[:12], blob[12:], aad.encode()).decode()


# ---------------------------------------------------------------- keyed hashes / signatures

def mac(purpose: str, message: str) -> str:
    return hmac.new(_sub(f"mac:{purpose}"), message.encode(), hashlib.sha256).hexdigest()


def verify_mac(purpose: str, message: str, expected: str | None) -> bool:
    return bool(expected) and hmac.compare_digest(mac(purpose, message), expected)


def keyed_hash(purpose: str, secret_value: str) -> str:
    """Hash for high-entropy secrets (tokens, recovery codes): fast but peppered."""
    return mac(f"hash:{purpose}", secret_value)
