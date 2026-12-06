"""PQSB engine for the wallet — real implementation.

Wired to the proven Litecoin PQSB port
(~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app/), now that Ash
has said in plain words (2026-12-05 13:04 EST) to run / build / test that
port code to build the wallet, including regtest and testnet runs.

Design:
- create_vault() calls the port CLI (`python3 -m qsb2 p2wsh new`)
  with level 80, reads the lock JSON, and immediately encrypts it into
  the EncryptedVaultStore — the plaintext lock file is deleted right
  after (never kept as the wallet's storage). No secret is ever logged
  or returned by this module.
- solve_spend() builds the spend in-process from the port library
  (qsb2.p2wsh_pins / qsb2.solver / qsb2.model / qsb2.tx) so a change
  output to a fresh vault is possible — the port CLI's `p2wsh spend`
  only builds a single-output spend. The spend is checked with the
  Python model and the relay rules before it is returned; the caller
  broadcasts (regtest node RPC, or XChain encoder for testnet/mainnet).
- The solver is the proven CPU solver (search_shani_cpu). Level 80
  takes ~7 min mean; progress_cb is called from the solver's log
  callback with tries / seconds so far.
- MockEngine stays for UI-flow demo only (PQSB_WALLET_DEMO=1), fake txid.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import uuid

PORT_DIR = os.path.expanduser(
    "~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app")
SOLVER = os.path.join(PORT_DIR, "solver", "search_shani_cpu")
LEVEL = 80
DEFAULT_FEE_LITOSHI = 2000


class EngineNotEnabled(Exception):
    """Raised when the real engine cannot be constructed (no password / no port)."""


class RealPqsbEngine:
    def __init__(self, password: str, store=None, port_dir: str = PORT_DIR,
                 solver: str = SOLVER):
        if not password:
            raise EngineNotEnabled(
                "Real PQSB engine needs a wallet password (PQSB_WALLET_PASSWORD) "
                "for the encrypted vault store.")
        if not os.path.isdir(port_dir):
            raise EngineNotEnabled(f"PQSB port not found at {port_dir}")
        if not os.path.exists(solver):
            raise EngineNotEnabled(f"PQSB solver not found at {solver}")
        self.password = password
        self.port_dir = port_dir
        self.solver = solver
        self.store = store
        sys.path.insert(0, port_dir)

    # -- vault creation -------------------------------------------------
    def create_vault(self, network: str = "main") -> dict:
        """Create a fresh level-80 vault. Returns public metadata only."""
        vault_id = str(uuid.uuid4())
        tmpdir = tempfile.mkdtemp(prefix="pqsb-vault-")
        lock_path = os.path.join(tmpdir, "lock.json")
        try:
            r = subprocess.run(
                [sys.executable, "-m", "qsb2", "p2wsh", "new", lock_path,
                 "--network", network, "--level", str(LEVEL)],
                cwd=self.port_dir, capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                raise RuntimeError(f"qsb2 p2wsh new failed: {r.stdout} {r.stderr}")
            address = None
            for line in r.stdout.splitlines():
                if "fund once:" in line:
                    address = line.split("fund once:", 1)[1].strip()
            if not address:
                raise RuntimeError(f"no vault address in qsb2 output: {r.stdout}")
            with open(lock_path) as f:
                lock_dict = json.load(f)
            if self.store is not None:
                self.store.put(vault_id, lock_dict)
            return {"vault_id": vault_id, "address": address,
                    "network": network, "level": LEVEL}
        finally:
            # Plaintext lock must not survive: overwrite then remove.
            try:
                if os.path.exists(lock_path):
                    with open(lock_path, "wb") as f:
                        f.write(b"\x00" * os.path.getsize(lock_path))
                    os.unlink(lock_path)
            finally:
                os.rmdir(tmpdir)

    def _load_lock(self, vault_id: str):
        from qsb2 import p2wsh_pins
        if self.store is None:
            raise EngineNotEnabled("no encrypted vault store attached to the engine")
        return p2wsh_pins.from_json(self.store.get(vault_id))

    # -- spending -------------------------------------------------------
    def solve_spend(self, vault: dict, outpoint: str, input_amount: int,
                    destination: str, amount: int,
                    fee: int = DEFAULT_FEE_LITOSHI,
                    progress_cb=None, change_address: str | None = None,
                    change_amount: int = 0, network: str | None = None) -> dict:
        """Solve a level-80 PQSB spend. `vault` is the public metadata dict
        (vault_id, address, network). `input_amount` is the vault's funded
        amount — the amount the BIP143 sighash is computed over; `amount`
        is the payout to `destination`. They MUST NOT be confused: using
        the payout as the sighash amount builds a spend the Python model
        accepts but a node rejects (CHECKSIG failure). Returns
        txid/hex/vsize/tries/seconds. Does NOT broadcast. Change, if any,
        goes to `change_address`."""
        from qsb2 import model, solver as solver_mod
        from qsb2.tx import Tx, Input, script_of_address
        net = network or vault.get("network", "main")
        if fee != DEFAULT_FEE_LITOSHI:
            raise ValueError(
                f"fee must be exactly {DEFAULT_FEE_LITOSHI} litoshis, got {fee}")
        if amount + fee + change_amount != input_amount:
            raise ValueError(
                f"amount {amount} + fee {fee} + change {change_amount} "
                f"!= input amount {input_amount}")
        lock = self._load_lock(vault["vault_id"])
        txid, vout = outpoint.split(":")
        vout = int(vout)
        tx = Tx(2, 0)
        tx.inputs.append(Input(txid, vout))
        outputs = [(amount, script_of_address(destination, net))]
        if change_amount and change_address:
            if change_amount < 1000:
                raise ValueError("change below 1,000 litoshis is dust; raise the amount")
            outputs.append((change_amount, script_of_address(change_address, net)))
        tx.outputs = outputs

        started = time.time()
        log_lines = []

        def _log(msg):
            log_lines.append(msg)
            if progress_cb:
                # solver log lines look like "  1,234,567 tries in 12 s, ..."
                progress_cb({"tries": None, "elapsed_s": round(time.time() - started, 1),
                             "note": msg.strip()})

        sol, tries, secs = solver_mod.search(lock, tx, input_amount, self.solver, log=_log)
        tx.inputs[0].witness = lock.witness(tx, input_amount, sol)
        good, why, _peak = model.run(lock.script, tx.inputs[0].witness[:-1],
                                     tx, 0, input_amount, legacy=False)
        relay = model.p2wsh_relay_rules(tx.inputs[0].witness)
        if not good:
            raise RuntimeError(f"PQSB spend failed the Python model: {why}")
        if relay:
            raise RuntimeError(f"PQSB spend fails relay rules: {relay}")
        raw = tx.serialize().hex()
        if progress_cb:
            progress_cb({"tries": tries, "elapsed_s": round(time.time() - started, 1),
                         "note": "solved, model accepted, relay rules hold"})
        return {"txid": tx.txid(), "hex": raw, "vsize": tx.vsize(),
                "witness_items": len(tx.inputs[0].witness),
                "tries": tries, "seconds": secs,
                "model": why, "relay_rules": relay or "all hold"}


class MockEngine:
    """DEMO ONLY. Simulates a ~7-minute solve with progress callbacks and
    returns a fake txid. Produces no real transaction and broadcasts nothing.
    """
    def __init__(self, simulated_seconds: float = 10.0):
        self.simulated_seconds = simulated_seconds

    def create_vault(self, network="main"):
        prefix = {"main": "ltc1q", "test": "tltc1q",
                  "regtest": "rltc1q"}.get(network, "ltc1q")
        return {"vault_id": "demo-" + str(uuid.uuid4()),
                "address": prefix + "demo00000000000000000000000000000000000000000000000000",
                "network": network, "level": 80, "demo": True}

    def solve_spend(self, vault, outpoint, input_amount, destination,
                    amount, fee=DEFAULT_FEE_LITOSHI, progress_cb=None, **kwargs):
        steps = 10
        for i in range(1, steps + 1):
            time.sleep(self.simulated_seconds / steps)
            if progress_cb:
                progress_cb({"tries": i * 400_000_000,
                             "elapsed_s": i * self.simulated_seconds / steps,
                             "step": i, "steps": steps})
        return {"txid": "demo" + "0" * 60, "hex": "", "vsize": 1061,
                "witness_items": 51, "demo": True}


def get_engine(password: str | None = None, store=None):
    """Real engine when a password is supplied, MockEngine in demo mode."""
    if os.environ.get("PQSB_WALLET_DEMO") == "1":
        return MockEngine()
    return RealPqsbEngine(password or os.environ.get("PQSB_WALLET_PASSWORD"),
                          store=store)
