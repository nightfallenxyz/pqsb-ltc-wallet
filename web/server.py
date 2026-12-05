"""PQSB Litecoin wallet — web server (stdlib only).

Serves the UI and a small JSON API on top of core/wallet_core.py.
Same server is used by the PC launcher (bound to localhost).

Security notes:
- Binds to 127.0.0.1 by default. Do not expose publicly.
- Vault secrets live ONLY in the encrypted vault store
  (core/vault_store.py, password from PQSB_WALLET_PASSWORD). The server
  never logs or returns a vault secret. /api/* returns metadata only.
- Every send is a level-80 PQSB spend, solved in a background thread
  (~7 min). POST /api/send returns a job id immediately; poll
  GET /api/jobs/<id> for progress. Cancelling before broadcast leaves
  the vault unspent (the solve itself cannot be interrupted mid-run;
  the cancel flag is honoured before any broadcast).
- Broadcast: XChain encoder first (curl, browser User-Agent — plain
  urllib was Cloudflare-403'd on mainnet), litecoinspace push fallback.
  Spend hex is saved locally (mode 600) before broadcast.
- Demo mode (PQSB_WALLET_DEMO=1) uses MockEngine: fake txids, labelled.

Run:  python3 web/server.py [--host 127.0.0.1] [--port 8765]
Demo: PQSB_WALLET_DEMO=1 python3 web/server.py
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.wallet_core import (EXPECTED_SOLVE_SECONDS, PROVEN_FEE_LITOSHI,
                              VaultRecord, VaultStore, litoshi_to_ltc,
                              plan_send)
from core.pqsb_engine import EngineNotEnabled, get_engine
from core.vault_store import EncryptedVaultStore

HERE = Path(__file__).resolve().parent
WALLET_DIR = HERE.parent
DATA_DIR = WALLET_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
STORE_PATH = DATA_DIR / "vaults.json"
ENC_PATH = DATA_DIR / "vaults.enc.json"
JOBS_PATH = DATA_DIR / "jobs.json"
SPENDS_DIR = DATA_DIR / "spends"
SPENDS_DIR.mkdir(exist_ok=True)

UA = {"User-Agent": "Mozilla/5.0 (PQSB-LTC-Wallet/0.1)"}
XCHAIN = {"main": "https://encoder.xchain.io/LTC/",
          "test": "https://encoder.xchain.io/TLTC/"}
LITECOINSPACE = {"main": "https://litecoinspace.org/api",
                 "test": "https://litecoinspace.org/testnet/api"}


def explorer_get(network: str, path: str, timeout: int = 20):
    base = LITECOINSPACE.get(network, LITECOINSPACE["main"])
    req = urllib.request.Request(base + path, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def broadcast_xchain(network: str, hex_tx: str) -> str:
    """Broadcast via XChain encoder (curl, browser UA). Returns txid."""
    url = XCHAIN[network]
    payload = json.dumps({"jsonrpc": "2.0", "id": 1,
                          "method": "broadcast_tx", "params": {"tx_hex": hex_tx}})
    r = subprocess.run(["curl", "-s", "-m", "90", "-A",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                        "-H", "Content-Type: application/json",
                        "-d", payload, url],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"XChain curl failed: {r.stderr.strip()}")
    data = json.loads(r.stdout)
    if "error" in data:
        raise RuntimeError(f"XChain error: {data['error']}")
    return data["result"]["txid"]


def broadcast_litecoinspace(network: str, hex_tx: str) -> str:
    base = LITECOINSPACE[network]
    req = urllib.request.Request(base + "/tx", data=hex_tx.encode(),
                                 method="POST", headers=UA)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode().strip()


def broadcast(network: str, hex_tx: str) -> tuple[str, str]:
    """Try XChain first, then litecoinspace. Returns (txid, route)."""
    try:
        return broadcast_xchain(network, hex_tx), "xchain"
    except Exception as e:
        last = e
    try:
        return broadcast_litecoinspace(network, hex_tx), "litecoinspace"
    except Exception as e2:
        raise RuntimeError(f"broadcast failed: xchain: {last}; litecoinspace: {e2}")


# -- jobs (persisted so a job survives a UI refresh / server restart) ---
_jobs_lock = threading.Lock()
_jobs: dict = {}
_cancelled: set[str] = set()


def _load_jobs():
    if JOBS_PATH.exists():
        with open(JOBS_PATH) as f:
            _jobs.update(json.load(f))


def _save_jobs():
    tmp = str(JOBS_PATH) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(_jobs, f, indent=2)
    os.replace(tmp, JOBS_PATH)
    os.chmod(JOBS_PATH, 0o600)


_load_jobs()


def _engine():
    demo = os.environ.get("PQSB_WALLET_DEMO") == "1"
    if demo:
        return get_engine()
    password = os.environ.get("PQSB_WALLET_PASSWORD")
    if not password:
        raise EngineNotEnabled(
            "Real PQSB engine needs PQSB_WALLET_PASSWORD set (the password "
            "for the encrypted vault store). Demo mode: PQSB_WALLET_DEMO=1.")
    store = EncryptedVaultStore(str(ENC_PATH), password)
    return get_engine(password=password, store=store)


def _run_send_job(job_id: str):
    """Background thread: solve, then (unless cancelled) broadcast."""
    with _jobs_lock:
        job = _jobs[job_id]
    store = VaultStore(str(STORE_PATH))
    try:
        engine = _engine()
        vault = store.vaults[job["vault_id"]]
        job["status"] = "solving"
        with _jobs_lock:
            _jobs[job_id] = job; _save_jobs()

        def progress(p):
            job["progress"] = p
            with _jobs_lock:
                _jobs[job_id] = job; _save_jobs()

        result = engine.solve_spend(
            vault.__dict__, f"{vault.funded_txid}:{vault.funded_vout}",
            vault.amount_litoshi, job["destination"], job["amount_litoshi"],
            job["fee_litoshi"],
            progress_cb=progress,
            change_address=job.get("change_address"),
            change_amount=job.get("change_litoshi") or 0,
            network=vault.network)
        job["spend"] = result
        job["status"] = "built"
        # Save the signed hex before broadcast (mode 600) so a failed
        # broadcast can be retried manually.
        hex_path = SPENDS_DIR / f"spend-{result['txid']}.hex"
        fd = os.open(hex_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(result["hex"] + "\n")
        with _jobs_lock:
            _jobs[job_id] = job; _save_jobs()

        if job_id in _cancelled:
            job["status"] = "cancelled"
            job["error"] = "cancelled before broadcast; vault stays unspent"
            # The solve ran to completion (the solver subprocess cannot be
            # interrupted mid-run); only the broadcast was withheld.
            job["cancelled_after_solve"] = True
            with _jobs_lock:
                _jobs[job_id] = job; _save_jobs()
            return
        if vault.network == "regtest":
            # No public broadcast route on regtest: the node driver
            # broadcasts via RPC. The spend is built and saved above.
            job["status"] = "built"
            job["error"] = "regtest: broadcast via the local node (sendrawtransaction)"
            with _jobs_lock:
                _jobs[job_id] = job; _save_jobs()
            return
        txid, route = broadcast(vault.network, result["hex"])
        assert txid == result["txid"], f"broadcast returned {txid}, expected {result['txid']}"
        job["spend_txid"] = txid
        job["broadcast_route"] = route
        job["status"] = "broadcast"
        with _jobs_lock:
            _jobs[job_id] = job; _save_jobs()
    except Exception as e:
        job["status"] = "failed"
        job["error"] = str(e)
        with _jobs_lock:
            _jobs[job_id] = job; _save_jobs()


def _check_confirmation(job: dict):
    """If a broadcast job's tx is confirmed, retire the vault and fund
    the change vault. Best effort: explorer errors leave it 'broadcast'."""
    if job.get("status") != "broadcast" or not job.get("spend_txid"):
        return
    store = VaultStore(str(STORE_PATH))
    vault = store.vaults.get(job["vault_id"])
    if vault is None:
        return
    try:
        st = explorer_get(vault.network, f"/tx/{job['spend_txid']}")
    except Exception:
        return
    status = st.get("status", {})
    if not status.get("confirmed"):
        return
    store.retire(job["vault_id"], job["spend_txid"])
    if job.get("change_vault_id") and job.get("change_litoshi"):
        cv = store.vaults.get(job["change_vault_id"])
        if cv is not None:
            cv.status = "funded"
            cv.funded_txid = job["spend_txid"]
            cv.funded_vout = 1
            cv.amount_litoshi = job["change_litoshi"]
            store.save()
    job["status"] = "confirmed"
    job["block_height"] = status.get("block_height")
    with _jobs_lock:
        _jobs[job["job_id"]] = job; _save_jobs()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(HERE), **kw)

    def log_message(self, *a):
        pass  # never log request bodies / query strings (may contain addresses)

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n).decode() or "{}")

    def do_GET(self):
        store = VaultStore(str(STORE_PATH))
        if self.path == "/api/status":
            demo = os.environ.get("PQSB_WALLET_DEMO") == "1"
            return self._json({
                "engine": "mock-demo" if demo else "real-pqsb",
                "demo": demo,
                "level": 80, "fee_litoshi": PROVEN_FEE_LITOSHI,
                "expected_solve_seconds": EXPECTED_SOLVE_SECONDS,
                "warning": "PQSB is experimental and unaudited. "
                           "Loss of the encrypted vault store = funds locked forever.",
            })
        if self.path == "/api/balance":
            return self._json({
                "balance_litoshi": store.balance_litoshi(),
                "balance_ltc": litoshi_to_ltc(store.balance_litoshi()),
                "vaults": [v.__dict__ for v in store.vaults.values()],
                "receive_addresses": store.active_receive_addresses(),
            })
        if self.path.startswith("/api/jobs/"):
            job_id = self.path.rsplit("/", 1)[-1]
            job = _jobs.get(job_id)
            if job is None:
                return self._json({"error": "unknown job"}, status=404)
            _check_confirmation(job)
            return self._json({"job": _jobs.get(job_id, job)})
        if self.path == "/api/jobs":
            return self._json({"jobs": list(_jobs.values())})
        if self.path.startswith("/api/address/"):
            addr = self.path.rsplit("/", 1)[-1]
            try:
                txs = explorer_get("main", f"/address/{addr}/txs")
            except Exception as e:
                return self._json({"address": addr, "error": str(e)}, status=502)
            return self._json({"address": addr, "txs": txs,
                               "explorer": f"https://litecoinspace.org/address/{addr}"})
        return super().do_GET()

    def do_POST(self):
        store = VaultStore(str(STORE_PATH))
        if self.path == "/api/receive":
            try:
                engine = _engine()
            except EngineNotEnabled as e:
                return self._json({"error": str(e)}, status=503)
            body = self._read_json()
            network = body.get("network", "main")
            vault = engine.create_vault(network)
            store.add(VaultRecord(vault_id=vault["vault_id"],
                                  address=vault["address"], network=network,
                                  level=80, secret_ref=vault["vault_id"]))
            return self._json({"address": vault["address"],
                               "vault_id": vault["vault_id"],
                               "demo": vault.get("demo", False),
                               "note": "Fresh one-use PQSB vault. Retired forever once spent."})
        if self.path == "/api/send":
            body = self._read_json()
            try:
                vault = store.vaults[body["vault_id"]]
                job = plan_send(vault, body["destination"],
                                int(body["amount_litoshi"]))
            except Exception as e:
                return self._json({"error": str(e)}, status=400)
            # Change goes to a fresh vault, created now (before solving).
            change_address = None
            if job.change_litoshi:
                try:
                    engine = _engine()
                except EngineNotEnabled as e:
                    return self._json({"error": str(e)}, status=503)
                cv = engine.create_vault(vault.network)
                store.add(VaultRecord(vault_id=cv["vault_id"],
                                      address=cv["address"], network=vault.network,
                                      level=80, secret_ref=cv["vault_id"]))
                job.change_vault_id = cv["vault_id"]
                change_address = cv["address"]
            jd = job.__dict__
            jd["change_address"] = change_address
            jd["status"] = "solving"
            with _jobs_lock:
                _jobs[job.job_id] = jd; _save_jobs()
            vault.status = "spending"
            store.save()
            threading.Thread(target=_run_send_job, args=(job.job_id,),
                             daemon=True).start()
            return self._json({"job": jd, "note":
                               "Solving in the background (~7 min). "
                               "Poll GET /api/jobs/<id>. Cancel with "
                               "POST /api/jobs/<id>/cancel before broadcast."})
        if self.path.startswith("/api/jobs/") and self.path.endswith("/cancel"):
            job_id = self.path.split("/")[3]
            job = _jobs.get(job_id)
            if job is None:
                return self._json({"error": "unknown job"}, status=404)
            if job.get("status") in ("broadcast", "confirmed"):
                return self._json({"error": "too late to cancel: already broadcast",
                                   "job": job}, status=409)
            _cancelled.add(job_id)
            # If still solving, the flag is honoured before broadcast.
            # If still in draft, mark cancelled now.
            if job.get("status") in ("draft", "solving"):
                job["status"] = "cancelled"
                job["error"] = "cancelled by user"
                store = VaultStore(str(STORE_PATH))
                v = store.vaults.get(job["vault_id"])
                if v is not None and v.status == "spending":
                    v.status = "funded"
                    store.save()
                with _jobs_lock:
                    _jobs[job_id] = job; _save_jobs()
            return self._json({"job": job})
        return self._json({"error": "unknown endpoint"}, status=404)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    print(f"PQSB Litecoin wallet on http://{args.host}:{args.port}/ "
          f"(demo={os.environ.get('PQSB_WALLET_DEMO') == '1'})")
    print("Engine: real PQSB (password required) unless PQSB_WALLET_DEMO=1 (mock, fake).")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
