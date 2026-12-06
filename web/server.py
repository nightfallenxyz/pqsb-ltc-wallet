"""PQSB Litecoin wallet — web server (stdlib only).

Serves the UI and a small JSON API on top of core/wallet_core.py.
Same server is used by the PC launcher (bound to localhost).

Security notes:
- Binds to 127.0.0.1 by default. --host 0.0.0.0 (or any non-loopback
  address) is REFUSED unless --allow-lan is passed explicitly, and then
  only with a warning: the API holds spend authority for the vaults.
- Every /api/* call requires the API token (header X-PQSB-Token, or
  ?token= for GETs): the token is SHA-256("pqsb-api-token-v1:" +
  wallet password), so the PC launcher — which knows the password —
  can compute it and open the browser with ?token=.... Without the
  token the API answers 401. Static UI assets need no token.
- Vault secrets live ONLY in the encrypted vault store
  (core/vault_store.py, password from PQSB_WALLET_PASSWORD). The server
  never logs or returns a vault secret. /api/* returns metadata only.
- A signed spend's hex is kept in the job ONLY while the job is in
  "built" state (the regtest path: the test driver broadcasts the hex
  via the local node). On broadcast it is stripped from the job; on
  cancel or failure the hex file AND the hex in the job are deleted,
  the vault is restored to "funded", and any orphan change vault is
  discarded. A failed/cancelled send never bricks a vault.
- Every send is a level-80 PQSB spend, solved in a background thread
  (~7 min). POST /api/send returns a job id immediately; poll
  GET /api/jobs/<id> for progress. Cancelling before broadcast leaves
  the vault unspent (the solve itself cannot be interrupted mid-run;
  the cancel flag is honoured before any broadcast).
- Funding scan: POST /api/refresh checks every vault's address
  against the explorer (litecoinspace UTXOs) and marks received
  vaults funded, with a confirmed/unconfirmed split. A vault that
  only ever had mark_funded called on it by a test script is not how
  real receives become spendable — the scan is.
- Broadcast: XChain encoder first (curl, browser User-Agent — plain
  urllib was Cloudflare-403'd on mainnet), litecoinspace push fallback.
  If both routes report failure, the explorer is checked for the txid
  before failure is reported: a tx that actually went out is recorded
  as broadcast, never retried.
- Demo mode (PQSB_WALLET_DEMO=1) uses MockEngine: fake txids, labelled,
  and its OWN store under data/demo/ — demo vaults can never touch the
  real vault store, jobs, or spend files.

Run:  python3 web/server.py [--host 127.0.0.1] [--port 8765] [--allow-lan]
Demo: PQSB_WALLET_DEMO=1 python3 web/server.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.wallet_core import (EXPECTED_SOLVE_SECONDS, PROVEN_FEE_LITOSHI,
                              VaultRecord, VaultStore, litoshi_to_ltc,
                              plan_send)
from core.pqsb_engine import EngineNotEnabled, get_engine
from core.vault_store import EncryptedVaultStore

HERE = Path(__file__).resolve().parent
WALLET_DIR = HERE.parent
DEMO = os.environ.get("PQSB_WALLET_DEMO") == "1"
# Demo mode gets its own data directory: demo vaults/jobs/spends must
# never share the real store (a demo send used to mark a real vault
# "spending" and never restore it).
DATA_DIR = WALLET_DIR / "data" / ("demo" if DEMO else "")
DATA_DIR.mkdir(parents=True, exist_ok=True)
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
MAX_JSON_BODY = 64 * 1024  # request bodies larger than this are refused
ADDRESS_RE = re.compile(r"^[a-zA-Z0-9]{26,90}$")


def api_token() -> str:
    """The API token: SHA-256 of a fixed prefix + the wallet password.
    The PC launcher computes the same value (it knows the password)
    and opens the browser with ?token=<token>. Demo mode has no
    password, so it uses the fixed string "demo" — demo funds are
    fake, but the token is still required."""
    password = os.environ.get("PQSB_WALLET_PASSWORD") or ("demo" if DEMO else "")
    return hashlib.sha256(b"pqsb-api-token-v1:" + password.encode()).hexdigest()


def _xchain_rpc(network: str, method: str, params: dict, timeout: int = 60):
    """One JSON-RPC call to the XChain encoder (curl, browser UA —
    plain urllib gets Cloudflare-blocked / dropped there too)."""
    url = XCHAIN[network]
    payload = json.dumps({"jsonrpc": "2.0", "id": 1,
                          "method": method, "params": params})
    r = subprocess.run(["curl", "-s", "-m", str(timeout), "-A",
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
    return data["result"]


def explorer_get(network: str, path: str, timeout: int = 20):
    """GET from litecoinspace. If that fails, address-UTXO lookups
    fall back to XChain's get_utxos (normalised to litecoinspace's
    shape): litecoinspace testnet is flaky — observed 2026-12-06
    dropping requests entirely (25 s timeouts even via curl) while
    mainnet and XChain answered in <1 s. The funding scan, the
    pre-solve re-validation and the broadcast-ambiguity check all
    depend on this, so a single-explorer outage must not brick them.
    Other paths (tx, outspend, history) have no second source and
    still raise."""
    base = LITECOINSPACE.get(network, LITECOINSPACE["main"])
    try:
        req = urllib.request.Request(base + path, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except Exception as first_error:
        m = re.fullmatch(r"/address/([^/]+)/utxo", path)
        if not m:
            raise
        try:
            data = _xchain_rpc(network, "get_utxos",
                               {"address": m.group(1)}, timeout=60)
        except Exception:
            raise first_error
        out = []
        for u in data.get("utxos", []):
            out.append({"txid": u["txid"], "vout": int(u["vout"]),
                        "value": int(u["value"]),
                        "status": {"confirmed":
                                   int(u.get("confirmations", 0) or 0) >= 1}})
        return out


def broadcast_xchain(network: str, hex_tx: str) -> str:
    """Broadcast via XChain encoder (curl, browser UA). Returns txid."""
    return _xchain_rpc(network, "broadcast_tx", {"tx_hex": hex_tx},
                       timeout=90)["txid"]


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


def tx_on_chain(network: str, txid: str) -> bool:
    """True if the explorer knows this txid (any status). Used after a
    broadcast failure to tell 'it went out anyway' from 'it did not'."""
    try:
        explorer_get(network, f"/tx/{txid}", timeout=20)
        return True
    except Exception:
        return False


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
    # Temp file is created mode 0600 (not the 0644 default).
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(_jobs, f, indent=2)
    os.replace(tmp, JOBS_PATH)
    os.chmod(JOBS_PATH, 0o600)


_load_jobs()


def _engine():
    if DEMO:
        return get_engine()
    password = os.environ.get("PQSB_WALLET_PASSWORD")
    if not password:
        raise EngineNotEnabled(
            "Real PQSB engine needs PQSB_WALLET_PASSWORD set (the password "
            "for the encrypted vault store). Demo mode: PQSB_WALLET_DEMO=1.")
    store = EncryptedVaultStore(str(ENC_PATH), password)
    return get_engine(password=password, store=store)


def _delete_spend_hex(job: dict) -> None:
    """Delete the signed hex for a job: the hex file on disk and the
    hex inside the job record. Called on cancel and on failure, so a
    signed spend never lingers after the send that made it is dead."""
    spend = job.get("spend") or {}
    txid = spend.get("txid") or job.get("spend_txid")
    if txid:
        try:
            (SPENDS_DIR / f"spend-{txid}.hex").unlink(missing_ok=True)
        except OSError:
            pass
    if isinstance(job.get("spend"), dict):
        job["spend"].pop("hex", None)


def _restore_vault_after_abort(job: dict) -> None:
    """A send that never broadcast leaves its vault funded and drops
    its orphan change vault (an unfunded change vault created for a
    send that never went out). Called on solve failure, broadcast
    failure, and cancel at any stage before broadcast."""
    store = VaultStore(str(STORE_PATH))
    v = store.vaults.get(job["vault_id"])
    if v is not None and v.status == "spending":
        v.status = "funded"
        store.save()
    cv_id = job.get("change_vault_id")
    if cv_id:
        cv = store.vaults.get(cv_id)
        if cv is not None and cv.status != "spent" \
                and not cv.funded_txid and cv.amount_litoshi == 0:
            del store.vaults[cv_id]
            store.save()


def _run_send_job(job_id: str):
    """Background thread: re-validate, solve, then (unless cancelled)
    broadcast."""
    with _jobs_lock:
        job = _jobs[job_id]
    store = VaultStore(str(STORE_PATH))
    try:
        engine = _engine()
        vault = store.vaults[job["vault_id"]]
        # Live UTXO re-validation before solving (not on regtest: there
        # is no public explorer, the local node is the source of truth
        # and the test driver checks the UTXO set directly; not in demo
        # mode: demo vaults are fake and never on-chain). An unreachable
        # explorer fails the job — never solve on doubt.
        if vault.network != "regtest" and not DEMO:
            try:
                utxos = explorer_get(vault.network, f"/address/{vault.address}/utxo")
            except Exception as e:
                raise RuntimeError(f"could not re-validate funding (explorer unreachable: {e})")
            if not any(u.get("txid") == vault.funded_txid
                       and u.get("vout") == vault.funded_vout
                       and u.get("value") == vault.amount_litoshi for u in utxos):
                raise RuntimeError("funding UTXO changed or is gone; balances were not refreshed")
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
        # broadcast can be retried manually — and so the regtest driver
        # can broadcast it via the local node (there is no public
        # broadcast route on regtest).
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
            _delete_spend_hex(job)
            _restore_vault_after_abort(job)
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
        try:
            txid, route = broadcast(vault.network, result["hex"])
        except Exception as e:
            # Broadcast ambiguity: both routes failed, but the tx may
            # have gone out anyway (e.g. XChain accepted it and its
            # response was unparseable). Check the explorer for the
            # txid before reporting failure — never retry a tx that is
            # already out, and never discard its change vault.
            if tx_on_chain(vault.network, result["txid"]):
                txid, route = result["txid"], "already-broadcast"
            else:
                raise RuntimeError(str(e))
        assert txid == result["txid"], f"broadcast returned {txid}, expected {result['txid']}"
        job["spend_txid"] = txid
        job["broadcast_route"] = route
        job["status"] = "broadcast"
        # The tx is public now; the job no longer needs the hex.
        _delete_spend_hex(job)
        with _jobs_lock:
            _jobs[job_id] = job; _save_jobs()
    except Exception as e:
        job["status"] = "failed"
        job["error"] = str(e)
        _delete_spend_hex(job)
        _restore_vault_after_abort(job)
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
            cv.funding_confirmed = True
            store.save()
    job["status"] = "confirmed"
    job["block_height"] = status.get("block_height")
    with _jobs_lock:
        _jobs[job["job_id"]] = job; _save_jobs()


def refresh_vaults(store: VaultStore) -> dict:
    """Funding scan: check every fresh/funded vault's address against
    the explorer and mark received vaults funded. Returns a report of
    what changed. Regtest vaults are skipped (no public explorer).
    A vault whose tracked funding UTXO is gone is checked with
    outspend: spent -> retired; not spent -> back to fresh (funding
    never arrived / explorer stale). Explorer errors leave the vault
    exactly as cached."""
    report: dict = {"refreshed": [], "errors": []}
    for v in list(store.vaults.values()):
        if v.status not in ("fresh", "funded"):
            continue
        if v.network == "regtest":
            report["errors"].append(
                {"vault_id": v.vault_id, "error": "regtest has no explorer; use the node"})
            continue
        try:
            utxos = explorer_get(v.network, f"/address/{v.address}/utxo")
        except Exception as e:
            report["errors"].append({"vault_id": v.vault_id, "error": str(e)})
            continue
        tracked = None
        if v.funded_txid is not None:
            tracked = next((u for u in utxos
                            if u.get("txid") == v.funded_txid
                            and u.get("vout") == v.funded_vout), None)
        if tracked is not None:
            changed = (v.status != "funded"
                       or v.amount_litoshi != tracked["value"]
                       or v.funding_confirmed != bool(tracked.get("status", {}).get("confirmed")))
            v.status = "funded"
            v.funded_txid = tracked["txid"]
            v.funded_vout = tracked["vout"]
            v.amount_litoshi = tracked["value"]
            v.funding_confirmed = bool(tracked.get("status", {}).get("confirmed"))
            if changed:
                report["refreshed"].append(
                    {"vault_id": v.vault_id, "address": v.address,
                     "amount_litoshi": v.amount_litoshi,
                     "confirmed": v.funding_confirmed})
        elif utxos:
            largest = max(utxos, key=lambda u: u.get("value", 0))
            v.status = "funded"
            v.funded_txid = largest["txid"]
            v.funded_vout = largest["vout"]
            v.amount_litoshi = largest["value"]
            v.funding_confirmed = bool(largest.get("status", {}).get("confirmed"))
            report["refreshed"].append(
                {"vault_id": v.vault_id, "address": v.address,
                 "amount_litoshi": v.amount_litoshi,
                 "confirmed": v.funding_confirmed})
        elif v.funded_txid is not None:
            # Funding UTXO gone and nothing at the address: was it spent?
            try:
                spent = explorer_get(v.network, f"/tx/{v.funded_txid}/outspend/{v.funded_vout}")
            except Exception as e:
                report["errors"].append({"vault_id": v.vault_id, "error": str(e)})
                continue
            if spent.get("spent"):
                store.retire(v.vault_id, spent.get("txid") or "")
                report["refreshed"].append(
                    {"vault_id": v.vault_id, "address": v.address, "spent": True,
                     "spend_txid": spent.get("txid")})
            else:
                v.status = "fresh"
                v.funded_txid = None
                v.funded_vout = None
                v.amount_litoshi = 0
                v.funding_confirmed = False
                report["refreshed"].append(
                    {"vault_id": v.vault_id, "address": v.address, "unfunded": True})
    store.save()
    return report


def _public_job(job: dict) -> dict:
    """A copy of a job safe to return over the API: the signed hex is
    removed except while the job is 'built' (the regtest path, where
    the test driver broadcasts the hex via the local node)."""
    out = dict(job)
    spend = job.get("spend")
    if isinstance(spend, dict) and "hex" in spend and job.get("status") != "built":
        spend = dict(spend)
        spend.pop("hex", None)
        out["spend"] = spend
    return out


# Only these paths may be served as static files. Anything else —
# notably server.py itself, which used to be served by
# SimpleHTTPRequestHandler — answers 404.
STATIC_FILES = {
    "": ("index.html", "text/html"),
    "index.html": ("index.html", "text/html"),
    "app.js": ("app.js", "text/javascript"),
    "manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
}


class Handler(BaseHTTPRequestHandler):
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
        if n < 0 or n > MAX_JSON_BODY:
            raise ValueError(f"request body too large ({n} bytes, max {MAX_JSON_BODY})")
        raw = self.rfile.read(n).decode() if n else "{}"
        try:
            return json.loads(raw)
        except json.JSONDecodeError as e:
            raise ValueError(f"invalid JSON body: {e}")

    def _api_path(self):
        """(path, query dict) for this request."""
        split = urllib.parse.urlsplit(self.path)
        return split.path, dict(urllib.parse.parse_qsl(split.query))

    def _require_auth(self, query) -> bool:
        token = self.headers.get("X-PQSB-Token") or query.get("token", "")
        return bool(token) and token == api_token()

    def do_GET(self):
        """Thin wrapper: any unhandled handler error becomes a
        JSON 500 instead of a dropped connection (a wrong-password
        vault store used to do exactly that on /api/receive)."""
        try:
            return self._do_GET()
        except Exception as e:  # noqa: BLE001 - last-resort guard
            try:
                return self._json({"error": f"internal error: {e}"},
                                  status=500)
            except Exception:
                return None

    def _do_GET(self):
        path, query = self._api_path()
        if path.startswith("/api/"):
            if not self._require_auth(query):
                return self._json(
                    {"error": "missing or invalid API token "
                              "(header X-PQSB-Token or ?token=)"}, status=401)
            store = VaultStore(str(STORE_PATH))
            if path == "/api/status":
                return self._json({
                    "engine": "mock-demo" if DEMO else "real-pqsb",
                    "demo": DEMO,
                    "level": 80, "fee_litoshi": PROVEN_FEE_LITOSHI,
                    "expected_solve_seconds": EXPECTED_SOLVE_SECONDS,
                    "warning": "PQSB is experimental and unaudited. "
                               "Loss of the encrypted vault store = funds locked forever.",
                })
            if path == "/api/balance":
                confirmed, unconfirmed = store.balance_split_litoshi()
                return self._json({
                    "balance_litoshi": store.balance_litoshi(),
                    "balance_ltc": litoshi_to_ltc(store.balance_litoshi()),
                    "confirmed_litoshi": confirmed,
                    "unconfirmed_litoshi": unconfirmed,
                    "vaults": [v.__dict__ for v in store.vaults.values()],
                    "receive_addresses": store.active_receive_addresses(),
                })
            if path.startswith("/api/jobs/"):
                job_id = path.rsplit("/", 1)[-1]
                job = _jobs.get(job_id)
                if job is None:
                    return self._json({"error": "unknown job"}, status=404)
                _check_confirmation(job)
                return self._json({"job": _public_job(_jobs.get(job_id, job))})
            if path == "/api/jobs":
                return self._json({"jobs": [_public_job(j) for j in _jobs.values()]})
            if path.startswith("/api/address/"):
                addr = urllib.parse.unquote(path.rsplit("/", 1)[-1])
                if not ADDRESS_RE.match(addr) or "/" in addr:
                    return self._json({"error": "invalid address"}, status=400)
                try:
                    txs = explorer_get("main", f"/address/{urllib.parse.quote(addr)}/txs")
                except Exception as e:
                    return self._json({"address": addr, "error": str(e)}, status=502)
                return self._json({"address": addr, "txs": txs,
                                   "explorer": f"https://litecoinspace.org/address/{addr}"})
            return self._json({"error": "unknown endpoint"}, status=404)
        # Static files: allowlist only.
        rel = path.lstrip("/")
        if rel in STATIC_FILES:
            fname, ctype = STATIC_FILES[rel]
            data = (HERE / fname).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if rel.startswith("icons/"):
            name = rel.split("/", 1)[1]
            if name in ("apple-touch-icon.png", "icon-192.png", "icon-512.png"):
                data = (HERE / "icons" / name).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        return self._json({"error": "not found"}, status=404)

    def do_POST(self):
        try:
            return self._do_POST()
        except Exception as e:  # noqa: BLE001 - last-resort guard
            try:
                return self._json({"error": f"internal error: {e}"},
                                  status=500)
            except Exception:
                return None

    def _do_POST(self):
        path, query = self._api_path()
        if not path.startswith("/api/"):
            return self._json({"error": "unknown endpoint"}, status=404)
        if not self._require_auth(query):
            return self._json(
                {"error": "missing or invalid API token "
                          "(header X-PQSB-Token or ?token=)"}, status=401)
        store = VaultStore(str(STORE_PATH))
        try:
            body = self._read_json()
        except ValueError as e:
            return self._json({"error": str(e)}, status=400)
        if path == "/api/refresh":
            report = refresh_vaults(store)
            confirmed, unconfirmed = store.balance_split_litoshi()
            report["balance_litoshi"] = store.balance_litoshi()
            report["confirmed_litoshi"] = confirmed
            report["unconfirmed_litoshi"] = unconfirmed
            return self._json(report)
        if path == "/api/receive":
            try:
                engine = _engine()
            except EngineNotEnabled as e:
                return self._json({"error": str(e)}, status=503)
            network = body.get("network", "main")
            vault = engine.create_vault(network)
            store.add(VaultRecord(vault_id=vault["vault_id"],
                                  address=vault["address"], network=network,
                                  level=80, secret_ref=vault["vault_id"]))
            return self._json({"address": vault["address"],
                               "vault_id": vault["vault_id"],
                               "demo": vault.get("demo", False),
                               "note": "Fresh one-use PQSB vault. Retired forever once spent."})
        if path == "/api/send":
            # Destination validation FIRST — before plan_send, before
            # any change vault is created, before the vault is marked
            # "spending". An invalid destination must not touch a vault.
            destination = body.get("destination", "")
            vault_id = body.get("vault_id")
            try:
                amount = int(body.get("amount_litoshi"))
            except (TypeError, ValueError):
                return self._json({"error": "amount_litoshi must be an integer"}, status=400)
            if not vault_id or vault_id not in store.vaults:
                return self._json({"error": "unknown vault"}, status=400)
            vault = store.vaults[vault_id]
            if not _valid_destination(destination, vault.network):
                return self._json({"error": "invalid destination address"}, status=400)
            try:
                job = plan_send(vault, destination, amount,
                                require_confirmed=not DEMO)
            except Exception as e:
                return self._json({"error": str(e)}, status=400)
            # Change goes to a fresh vault, created now (before solving).
            # plan_send already refused dust change, so no change vault
            # is created for a dusty send.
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
            return self._json({"job": _public_job(jd), "note":
                               "Solving in the background (~7 min). "
                               "Poll GET /api/jobs/<id>. Cancel with "
                               "POST /api/jobs/<id>/cancel before broadcast."})
        if path.startswith("/api/jobs/") and path.endswith("/cancel"):
            job_id = path.split("/")[3]
            job = _jobs.get(job_id)
            if job is None:
                return self._json({"error": "unknown job"}, status=404)
            if job.get("status") in ("broadcast", "confirmed"):
                return self._json({"error": "too late to cancel: already broadcast",
                                   "job": _public_job(job)}, status=409)
            _cancelled.add(job_id)
            # If still solving, the flag is honoured before broadcast.
            # If still in draft, mark cancelled now. Either way the
            # signed hex (if any) is deleted, the vault is restored,
            # and the orphan change vault is discarded.
            if job.get("status") in ("draft", "solving", "built"):
                job["status"] = "cancelled"
                job["error"] = "cancelled by user"
                _delete_spend_hex(job)
                _restore_vault_after_abort(job)
                with _jobs_lock:
                    _jobs[job_id] = job; _save_jobs()
            return self._json({"job": _public_job(job)})
        return self._json({"error": "unknown endpoint"}, status=404)


def _valid_destination(destination: str, network: str) -> bool:
    """True if the destination is a payable Litecoin address on this
    network. Real mode uses the port's script_of_address (bech32 /
    bech32m + program checks, base58 version bytes); demo mode has no
    port import, so it uses a shape check only."""
    if not isinstance(destination, str) or not ADDRESS_RE.match(destination):
        return False
    if DEMO:
        return True
    try:
        sys.path.insert(0, os.path.expanduser(
            "~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app"))
        from qsb2.tx import script_of_address
        script_of_address(destination, network)
        return True
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--allow-lan", action="store_true",
                    help="Allow binding to a non-loopback address. "
                         "Only use this on a network you trust: the API "
                         "holds spend authority for the vaults.")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_lan:
        print(f"Refusing to bind {args.host}: non-loopback hosts need "
              "--allow-lan (the wallet API holds spend authority).",
              file=sys.stderr)
        raise SystemExit(2)
    if args.allow_lan and args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: listening on {args.host} — anyone on your "
              "network who learns the API token can spend the vaults. "
              "Do not use --allow-lan on an untrusted network.")
    print(f"PQSB Litecoin wallet on http://{args.host}:{args.port}/ "
          f"(demo={DEMO})")
    print("Engine: real PQSB (password required) unless PQSB_WALLET_DEMO=1 (mock, fake).")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
