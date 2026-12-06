"""Encrypted-at-rest vault store for the PQSB Litecoin wallet.

Secrets (PQSB lock JSON, which is the spend authority for a vault) are
never stored in plaintext by the wallet. The whole store is one encrypted
blob on disk (mode 600):

  plaintext = JSON {vault_id: lock_dict, ...}
  key       = PBKDF2-HMAC-SHA256(password, salt, 200_000, 32 bytes)
  cipher    = AES-256-GCM, fresh 96-bit nonce per save
  blob      = {v: 2, salt, nonce, ciphertext} where ciphertext is the
              AES-GCM output (ciphertext || 16-byte tag)

This requires the ``cryptography`` package, installed in the wallet venv
(``wallet/.venv``, see README "Running the wallet"). If it is not
importable, encryption raises a clear error; the old v1 format below
can still be *read* with the stdlib alone, so existing stores are not
stranded.

Backward compatibility: v1 blobs (PBKDF2-HMAC-SHA256 200k, 64-byte key
split enc_key | mac_key, HMAC-SHA256 stream cipher, Encrypt-then-MAC)
are still readable and are upgraded to v2 on the next save. v1 was a
sound Encrypt-then-MAC construction, but it was a hand-rolled stream
cipher; v2 uses a standard audited AEAD primitive instead.

Loss of the store + password = funds locked forever (no recovery).
Leak of the store + password = anyone can spend the vaults.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
from pathlib import Path

PBKDF2_ITERS = 200_000
CIPHER_V2 = "aes-256-gcm"
CIPHER_V1 = "hmac-sha256-stream"

# If `cryptography` is not importable on the system Python, fall back to
# the wallet venv's site-packages (installed by `python3 -m venv .venv`
# + `pip install cryptography`). This lets `python3 web/server.py` work
# without the caller remembering to use .venv/bin/python.
try:
    import cryptography  # noqa: F401
except ImportError:
    _venv_lib = Path(__file__).resolve().parent.parent / ".venv" / "lib"
    if _venv_lib.is_dir():
        for _p in sorted(_venv_lib.glob("python*/site-packages")):
            if str(_p) not in sys.path:
                sys.path.insert(0, str(_p))


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _keystream(enc_key: bytes, nonce: bytes, nbytes: int) -> bytes:
    """v1 HMAC-SHA256 stream cipher — decryption of old blobs only."""
    out = bytearray()
    counter = 0
    while len(out) < nbytes:
        out += hmac.new(enc_key, nonce + counter.to_bytes(8, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return bytes(out[:nbytes])


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as e:
        raise RuntimeError(
            "AES-256-GCM needs the 'cryptography' package: run "
            "`python3 -m venv .venv && .venv/bin/pip install cryptography` "
            "in the wallet folder, or run the server with .venv/bin/python"
        ) from e
    return AESGCM


class EncryptedVaultStore:
    """One encrypted blob holding every vault's lock JSON, keyed by vault_id."""

    def __init__(self, path: str, password: str):
        if not password:
            raise ValueError("a wallet password is required for the encrypted vault store")
        self.path = path
        self.password = password
        self._locks: dict[str, dict] = {}
        self._version = 2
        if os.path.exists(path):
            self._load()

    # -- crypto ---------------------------------------------------------
    def _derive_v2(self, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", self.password.encode(),
                                   salt, PBKDF2_ITERS, dklen=32)

    def _derive_v1(self, salt: bytes):
        key = hashlib.pbkdf2_hmac("sha256", self.password.encode(),
                                  salt, PBKDF2_ITERS, dklen=64)
        return key[:32], key[32:]

    def _encrypt(self, plaintext: bytes) -> dict:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)  # 96-bit, fresh per save
        key = self._derive_v2(salt)
        ct = _aesgcm()(key).encrypt(nonce, plaintext, None)
        return {"v": 2, "kdf": "pbkdf2-sha256-200k", "cipher": CIPHER_V2,
                "salt": _b64(salt), "nonce": _b64(nonce),
                "ciphertext": _b64(ct)}

    def _decrypt(self, blob: dict) -> bytes:
        version = blob.get("v", 1)
        if version == 2:
            salt, nonce = _unb64(blob["salt"]), _unb64(blob["nonce"])
            ct = _unb64(blob["ciphertext"])
            key = self._derive_v2(salt)
            try:
                return _aesgcm()(key).decrypt(nonce, ct, None)
            except Exception as e:
                raise ValueError(
                    "vault store authentication failed — wrong password or tampered file"
                ) from e
        if version == 1:
            salt, nonce = _unb64(blob["salt"]), _unb64(blob["nonce"])
            ct, mac = _unb64(blob["ciphertext"]), _unb64(blob["mac"])
            enc_key, mac_key = self._derive_v1(salt)
            expect = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(expect, mac):
                raise ValueError("vault store authentication failed — wrong password or tampered file")
            ks = _keystream(enc_key, nonce, len(ct))
            return bytes(a ^ b for a, b in zip(ct, ks))
        raise ValueError(f"unsupported vault store version: {version!r}")

    # -- persistence ----------------------------------------------------
    def _load(self):
        with open(self.path) as f:
            blob = json.load(f)
        self._locks = json.loads(self._decrypt(blob).decode())
        self._version = blob.get("v", 1)

    def save(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        blob = self._encrypt(json.dumps(self._locks).encode())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(blob, f)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)
        self._version = 2

    # -- API ------------------------------------------------------------
    def put(self, vault_id: str, lock_dict: dict):
        self._locks[vault_id] = lock_dict
        self.save()

    def get(self, vault_id: str) -> dict:
        try:
            return self._locks[vault_id]
        except KeyError:
            raise KeyError(f"no vault secret stored for {vault_id}")

    def has(self, vault_id: str) -> bool:
        return vault_id in self._locks

    def vault_ids(self):
        return list(self._locks)
