"""Shared core for the PQSB Litecoin wallet (PC + web).

Pure logic: no UI, no network server, no PQSB engine import.
The PQSB engine is injected (see core/pqsb_engine.py) so the core can be
unit-tested with a mock and so the real engine stays behind one gate.

Level-80 facts (proven on mainnet 2026-12-05, do not re-derive here):
  9 positions / 79 commitments / 4 pins, 1,985-byte script,
  spend ~1,060-1,063 vB, 51 witness items, fee 2,000 litoshis in proven runs.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass, field

LEVEL = 80
PROVEN_FEE_LITOSHI = 2000
# Mean solve time observed (mainnet 442 s, testnet 592 s). Shown to the user
# as an expectation, never as a promise.
EXPECTED_SOLVE_SECONDS = 420
LITOSHI_PER_LTC = 100_000_000


def ltc_to_litoshi(ltc: float) -> int:
    return int(round(ltc * LITOSHI_PER_LTC))


def litoshi_to_ltc(n: int) -> float:
    return n / LITOSHI_PER_LTC


@dataclass
class VaultRecord:
    """One one-use PQSB vault. The secret itself is NEVER stored here in
    plaintext by the wallet: `secret_ref` is a key into the encrypted
    vault store (see VaultStore). This record is the public metadata."""
    vault_id: str
    address: str
    network: str  # 'main' | 'test' | 'regtest'
    level: int = LEVEL
    status: str = "fresh"  # fresh | funded | spending | spent | retired
    funded_txid: str | None = None
    funded_vout: int | None = None
    amount_litoshi: int = 0
    spent_by_txid: str | None = None
    created_at: float = field(default_factory=time.time)
    secret_ref: str = ""  # opaque reference, never a secret value


@dataclass
class SendJob:
    """State machine for one PQSB send. Resumable by job_id after a UI
    refresh; cancelling before broadcast leaves the vault unspent."""
    job_id: str
    vault_id: str
    destination: str
    amount_litoshi: int
    fee_litoshi: int = PROVEN_FEE_LITOSHI
    change_litoshi: int = 0
    change_vault_id: str | None = None
    status: str = "draft"  # draft|solving|built|broadcast|confirmed|failed|cancelled
    progress: dict = field(default_factory=dict)
    spend_txid: str | None = None
    error: str | None = None
    created_at: float = field(default_factory=time.time)

    def payout_litoshi(self) -> int:
        return self.amount_litoshi

    def total_needed(self) -> int:
        return self.amount_litoshi + self.fee_litoshi + self.change_litoshi


def plan_send(vault: VaultRecord, destination: str, amount_litoshi: int,
              fee_litoshi: int = PROVEN_FEE_LITOSHI) -> SendJob:
    """Validate a send against one vault and compute change.

    Change goes to a FRESH vault (created at broadcast time), never back to
    the spent vault and never to a normal address.
    """
    if vault.status not in ("funded",):
        raise ValueError(f"vault {vault.vault_id} is {vault.status}, not funded")
    if amount_litoshi <= 0:
        raise ValueError("amount must be positive")
    if amount_litoshi + fee_litoshi > vault.amount_litoshi:
        raise ValueError(
            f"vault holds {vault.amount_litoshi} litoshis, need "
            f"{amount_litoshi + fee_litoshi} (amount + fee)")
    change = vault.amount_litoshi - amount_litoshi - fee_litoshi
    return SendJob(job_id=str(uuid.uuid4()), vault_id=vault.vault_id,
                   destination=destination, amount_litoshi=amount_litoshi,
                   fee_litoshi=fee_litoshi, change_litoshi=change)


class VaultStore:
    """In-memory + JSON metadata store for vault records.

    NOTE: this skeleton stores metadata only. The encrypted secret store
    (password-derived key, per-vault encryption, mode-600 files) is part of
    the gated build — secrets must never be written here in plaintext.
    """
    def __init__(self, path: str):
        self.path = path
        self.vaults: dict[str, VaultRecord] = {}
        if os.path.exists(path):
            with open(path) as f:
                for item in json.load(f):
                    self.vaults[item["vault_id"]] = VaultRecord(**item)

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump([v.__dict__ for v in self.vaults.values()], f, indent=2)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def add(self, vault: VaultRecord) -> None:
        self.vaults[vault.vault_id] = vault
        self.save()

    def active_receive_addresses(self) -> list[str]:
        """Only unspent vaults may be shown as receive addresses."""
        return [v.address for v in self.vaults.values()
                if v.status in ("fresh", "funded")]

    def balance_litoshi(self) -> int:
        return sum(v.amount_litoshi for v in self.vaults.values()
                   if v.status == "funded")

    def retire(self, vault_id: str, spent_by_txid: str) -> None:
        v = self.vaults[vault_id]
        v.status = "spent"
        v.spent_by_txid = spent_by_txid
        self.save()
