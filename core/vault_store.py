"""Encrypted-at-rest vault store for the PQSB Litecoin wallet.

Secrets (PQSB lock JSON, which is the spend authority for a vault) are
never stored in plaintext by the wallet. The whole store is one encrypted
blob on disk (mode 600):

  plaintext = JSON {vault_id: lock_dict, ...}
  key       = PBKDF2-HMAC-SHA256(password, salt, 200_000, 64 bytes)
              split into enc_key (32) | mac_key (32)
  stream    = HMAC-SHA256(enc_key, nonce || counter) blocks, XORed with
              the plaintext (an HMAC-based stream cipher — Encrypt-then-MAC)
  blob      = {salt, nonce, mac, ciphertext} where
              mac = HMAC-SHA256(mac_key, nonce || ciphertext)

This is stdlib-only (no AES library is installed in this environment).
It is a sound Encrypt-then-MAC construction, but it is NOT AES-GCM and
must not be presented as such: replace with AES-GCM / libsodium before
any production use, and keep the password out of logs, shell history
and environment dumps. The password is held in memory only while the
server / test process runs.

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

PBKDF2_ITERS = 200_000


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _keystream(enc_key: bytes, nonce: bytes, nbytes: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < nbytes:
        out += hmac.new(enc_key, nonce + counter.to_bytes(8, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return bytes(out[:nbytes])


class EncryptedVaultStore:
    """One encrypted blob holding every vault's lock JSON, keyed by vault_id."""

    def __init__(self, path: str, password: str):
        if not password:
            raise ValueError("a wallet password is required for the encrypted vault store")
        self.path = path
        self.password = password
        self._locks: dict[str, dict] = {}
        if os.path.exists(path):
            self._load()

    # -- crypto ---------------------------------------------------------
    def _derive(self, salt: bytes):
        key = hashlib.pbkdf2_hmac("sha256", self.password.encode(),
                                  salt, PBKDF2_ITERS, dklen=64)
        return key[:32], key[32:]

    def _encrypt(self, plaintext: bytes) -> dict:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = self._derive(salt)
        ks = _keystream(enc_key, nonce, len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, ks))
        mac = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        return {"v": 1, "kdf": "pbkdf2-sha256-200k", "cipher": "hmac-sha256-stream",
                "salt": _b64(salt), "nonce": _b64(nonce),
                "mac": _b64(mac), "ciphertext": _b64(ct)}

    def _decrypt(self, blob: dict) -> bytes:
        salt, nonce = _unb64(blob["salt"]), _unb64(blob["nonce"])
        ct, mac = _unb64(blob["ciphertext"]), _unb64(blob["mac"])
        enc_key, mac_key = self._derive(salt)
        expect = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(expect, mac):
            raise ValueError("vault store authentication failed — wrong password or tampered file")
        ks = _keystream(enc_key, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))

    # -- persistence ----------------------------------------------------
    def _load(self):
        with open(self.path) as f:
            blob = json.load(f)
        self._locks = json.loads(self._decrypt(blob).decode())

    def save(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        blob = self._encrypt(json.dumps(self._locks).encode())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(blob, f)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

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
