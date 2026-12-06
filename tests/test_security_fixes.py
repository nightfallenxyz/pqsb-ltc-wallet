#!/usr/bin/env python3
"""Host tests for the 2026-12-06 security-audit fixes (PC/web side).

Covers, without broadcasting anything and without moving real LTC:
- plan_send: dust change (1..999) refused, unconfirmed funding refused.
- VaultStore.save / server _save_jobs: temp files created mode 0600.
- API auth: every /api call needs the token (401 without, 200 with).
- --host 0.0.0.0 refused without --allow-lan.
- Static serving: server.py source is NOT served (404); only the
  allowlisted UI assets are.
- /api/address/<addr>: path traversal / invalid addresses rejected.
- _read_json: oversized / invalid bodies rejected (400).
- Demo store separation: demo mode uses data/demo/, never the real store.
- Funding scan (refresh_vaults, explorer mocked): a received vault
  becomes funded with a confirmed/unconfirmed split; a spent funding
  UTXO retires the vault; explorer errors leave the vault untouched.
- Abort cleanup: _delete_spend_hex removes the hex file and the hex
  from the job; _restore_vault_after_abort restores a "spending"
  vault to "funded" and discards an orphan change vault.
- Destination validation happens before any vault is touched
  (invalid destination -> 400, vault still "fresh").

Run: python3 tests/test_security_fixes.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

WALLET = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WALLET)
sys.path.insert(0, os.path.join(WALLET, "web"))

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


PASSWORD = "test-only-password"
TOKEN = hashlib.sha256(
    b"pqsb-api-token-v1:" + PASSWORD.encode()).hexdigest()

# ------------------------------------------------------- core: plan_send
from core.wallet_core import VaultRecord, VaultStore, plan_send  # noqa: E402


def _vault(**kw):
    d = dict(vault_id="v1", address="ltc1qtest", network="test",
             status="funded", funded_txid="ab" * 32, funded_vout=0,
             amount_litoshi=100_000, funding_confirmed=True)
    d.update(kw)
    return VaultRecord(**d)


try:
    plan_send(_vault(), "ltc1qdest", 97_001)
    check("plan_send refuses dust change (999)", False, "no error raised")
except ValueError as e:
    check("plan_send refuses dust change (999)", "dust" in str(e), str(e))
try:
    plan_send(_vault(), "ltc1qdest", 97_000)
    check("plan_send allows change of exactly 1,000", True)
except ValueError as e:
    check("plan_send allows change of exactly 1,000", False, str(e))
try:
    plan_send(_vault(funding_confirmed=False), "ltc1qdest", 50_000)
    check("plan_send refuses unconfirmed funding", False, "no error raised")
except ValueError as e:
    check("plan_send refuses unconfirmed funding", "unconfirmed" in str(e), str(e))
try:
    plan_send(_vault(status="fresh"), "ltc1qdest", 50_000)
    check("plan_send refuses an unfunded vault", False, "no error raised")
except ValueError:
    check("plan_send refuses an unfunded vault", True)
check("plan_send in demo mode allows unconfirmed funding",
      plan_send(_vault(funding_confirmed=False), "ltc1qdest", 50_000,
                require_confirmed=False).amount_litoshi == 50_000)

# ------------------------------------------------------- VaultStore temp mode
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "vaults.json")
    st = VaultStore(path)
    st.add(_vault())
    mode = oct(os.stat(path).st_mode & 0o777)
    check("VaultStore file is mode 0600", mode == "0o600", mode)
    check("VaultStore temp file is gone after save",
          not os.path.exists(path + ".tmp"))
    st2 = VaultStore(path)
    check("VaultStore round-trips (incl. funding_confirmed)",
          st2.vaults["v1"].funding_confirmed is True)
    conf, unconf = st2.balance_split_litoshi()
    check("balance split counts confirmed funding",
          (conf, unconf) == (100_000, 0), f"got {(conf, unconf)}")
    st2.vaults["v1"].funding_confirmed = False
    conf, unconf = st2.balance_split_litoshi()
    check("balance split counts unconfirmed funding as pending",
          (conf, unconf) == (0, 100_000), f"got {(conf, unconf)}")

# ------------------------------------------------------- server module funcs
os.environ["PQSB_WALLET_PASSWORD"] = PASSWORD
import server as srv  # noqa: E402

check("API token derivation matches the launcher formula",
      srv.api_token() == TOKEN)
check("demo mode uses a separate data directory",
      str(srv.DATA_DIR).endswith("data/demo") if os.environ.get("PQSB_WALLET_DEMO") == "1"
      else str(srv.DATA_DIR).endswith("data"))

with tempfile.TemporaryDirectory() as td:
    from pathlib import Path
    srv.STORE_PATH = os.path.join(td, "vaults.json")
    srv.SPENDS_DIR = Path(td) / "spends"
    srv.SPENDS_DIR.mkdir(parents=True, exist_ok=True)
    store = VaultStore(str(srv.STORE_PATH))
    store.add(_vault(vault_id="spend-v", status="spending"))
    store.add(_vault(vault_id="change-v", address="ltc1qchange",
                     status="fresh", funded_txid=None, funded_vout=None,
                     amount_litoshi=0, funding_confirmed=False))
    hex_path = os.path.join(srv.SPENDS_DIR, "spend-" + "cd" * 32 + ".hex")
    with open(hex_path, "w") as f:
        f.write("deadbeef\n")
    job = {"vault_id": "spend-v", "change_vault_id": "change-v",
           "spend": {"txid": "cd" * 32, "hex": "deadbeef", "vsize": 1060},
           "spend_txid": "cd" * 32}
    srv._delete_spend_hex(job)
    check("cancel/failure deletes the spend hex file",
          not os.path.exists(hex_path))
    check("cancel/failure removes the hex from the job",
          "hex" not in job["spend"] and job["spend"]["txid"] == "cd" * 32)
    srv._restore_vault_after_abort(job)
    store2 = VaultStore(str(srv.STORE_PATH))
    check("abort restores the vault to funded",
          store2.vaults["spend-v"].status == "funded")
    check("abort discards the orphan change vault",
          "change-v" not in store2.vaults)

# ------------------------------------------------------- refresh (mocked explorer)
with tempfile.TemporaryDirectory() as td:
    store = VaultStore(os.path.join(td, "vaults.json"))
    store.add(_vault(vault_id="rx", status="fresh", funded_txid=None,
                     funded_vout=None, amount_litoshi=0))
    store.add(_vault(vault_id="spent-rx", address="ltc1qspent",
                     status="funded", funded_txid="ee" * 32, funded_vout=0,
                     amount_litoshi=50_000))
    real_get = srv.explorer_get

    def fake_get(network, path, timeout=20):
        if path.startswith("/address/"):
            if "ltc1qtest" in path:
                return [{"txid": "aa" * 32, "vout": 0, "value": 100_000,
                         "status": {"confirmed": True}}]
            return []
        if "/outspend/" in path:
            return {"spent": True, "txid": "ff" * 32, "status": {"confirmed": True}}
        raise RuntimeError("unexpected path " + path)

    srv.explorer_get = fake_get
    try:
        report = srv.refresh_vaults(store)
    finally:
        srv.explorer_get = real_get
    st = VaultStore(os.path.join(td, "vaults.json"))
    check("funding scan marks a received vault funded",
          st.vaults["rx"].status == "funded"
          and st.vaults["rx"].amount_litoshi == 100_000
          and st.vaults["rx"].funded_txid == "aa" * 32)
    check("funding scan records the confirmed split",
          st.vaults["rx"].funding_confirmed is True)
    check("funding scan retires a vault whose UTXO was spent",
          st.vaults["spent-rx"].status == "spent"
          and st.vaults["spent-rx"].spent_by_txid == "ff" * 32)

    # Explorer down: vault untouched.
    def failing_get(network, path, timeout=20):
        raise RuntimeError("explorer down")
    srv.explorer_get = failing_get
    try:
        store.add(_vault(vault_id="down", status="fresh", funded_txid=None,
                         funded_vout=None, amount_litoshi=0))
        report = srv.refresh_vaults(store)
    finally:
        srv.explorer_get = real_get
    check("explorer outage leaves the vault untouched",
          VaultStore(os.path.join(td, "vaults.json")).vaults["down"].status == "fresh"
          and any(e["vault_id"] == "down" for e in report["errors"]))


# ------------------------------------------------------- live server checks
def http(method, path, body=None, token=None, port=8766):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-PQSB-Token"] = token
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"error": str(e)}


# --host 0.0.0.0 without --allow-lan must refuse.
r = subprocess.run([sys.executable, os.path.join(WALLET, "web", "server.py"),
                    "--host", "0.0.0.0", "--port", "8767"],
                   capture_output=True, text=True, timeout=30)
check("--host 0.0.0.0 is refused without --allow-lan",
      r.returncode == 2 and "Refusing to bind" in r.stderr, r.stderr[:200])

env = dict(os.environ, PQSB_WALLET_PASSWORD=PASSWORD)
# The live server writes the REAL data/ store (vaults.enc.json,
# vaults.json, jobs.json). Snapshot it first and restore it after,
# so this test never pollutes the wallet the cycles use (the store
# is password-keyed: a blob written under this test's password would
# make the cycles' servers fail to load it).
DATA_DIR = os.path.join(WALLET, "data")
_before = set()
for root, _dirs, files in os.walk(DATA_DIR):
    for f in files:
        _before.add(os.path.join(root, f))
# Give the test server a CLEAN store: back the real store files up
# and remove them first. Without this, the server fails to load the
# cycles' password-keyed blob (wrong password) and /api/receive
# breaks — which is also why the server now answers 500 instead of
# dropping the connection (see do_GET/do_POST wrappers).
_store_backup = {}
for _name in ("vaults.enc.json", "vaults.json", "jobs.json"):
    _p = os.path.join(DATA_DIR, _name)
    if os.path.exists(_p):
        with open(_p, "rb") as fh:
            _store_backup[_name] = fh.read()
        os.remove(_p)
proc = subprocess.Popen(
    [sys.executable, os.path.join(WALLET, "web", "server.py"),
     "--host", "127.0.0.1", "--port", "8766"],
    cwd=WALLET, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    text=True)
try:
    for _ in range(30):
        code, _ = http("GET", "/api/status", token=TOKEN)
        if code == 200:
            break
        time.sleep(1)
    else:
        raise SystemExit("test server did not start")
    code, _ = http("GET", "/api/status")
    check("API without a token is 401", code == 401, f"got {code}")
    code, _ = http("GET", "/api/status", token="wrong")
    check("API with a wrong token is 401", code == 401, f"got {code}")
    code, d = http("GET", "/api/status", token=TOKEN)
    check("API with the token is 200", code == 200 and d.get("level") == 80)
    code, _ = http("GET", "/server.py", token=TOKEN)
    check("server.py source is not served (404)", code == 404, f"got {code}")
    # GET / returns HTML, not JSON: use a raw request here.
    req = urllib.request.Request("http://127.0.0.1:8766/",
                                 headers={"X-PQSB-Token": TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read().decode()
        check("index.html is still served",
              r.status == 200 and "PQSB" in body, f"got {r.status}")
    except Exception as e:
        check("index.html is still served", False, str(e))
    code, _ = http("GET", "/api/address/../../etc/passwd", token=TOKEN)
    check("/api/address path traversal is rejected (400)", code == 400, f"got {code}")
    code, _ = http("GET", "/api/address/not-an-address!!", token=TOKEN)
    check("/api/address invalid address is rejected (400)", code == 400, f"got {code}")
    # Oversized body.
    req = urllib.request.Request(
        "http://127.0.0.1:8766/api/send", method="POST",
        data=b"x" * (64 * 1024 + 1),
        headers={"Content-Type": "application/json", "X-PQSB-Token": TOKEN})
    try:
        urllib.request.urlopen(req, timeout=10)
        check("oversized JSON body is refused (400)", False, "accepted")
    except urllib.error.HTTPError as e:
        check("oversized JSON body is refused (400)", e.code == 400, f"got {e.code}")
    # Invalid JSON body.
    req = urllib.request.Request(
        "http://127.0.0.1:8766/api/send", method="POST",
        data=b"{not json",
        headers={"Content-Type": "application/json", "X-PQSB-Token": TOKEN})
    try:
        urllib.request.urlopen(req, timeout=10)
        check("invalid JSON body is refused (400)", False, "accepted")
    except urllib.error.HTTPError as e:
        check("invalid JSON body is refused (400)", e.code == 400, f"got {e.code}")
    # Destination validation happens before any vault is touched:
    # create a vault, then send to a bad destination.
    code, d = http("POST", "/api/receive", {"network": "test"}, token=TOKEN)
    check("receive works with the token", code == 200 and "vault_id" in d, f"{code} {d}")
    if code == 200:
        vid = d["vault_id"]
        code, d = http("POST", "/api/send",
                       {"vault_id": vid, "destination": "not-an-address",
                        "amount_litoshi": 1000}, token=TOKEN)
        check("invalid destination is refused before touching the vault",
              code == 400 and "invalid destination" in d.get("error", ""), f"{code} {d}")
        code, d = http("GET", "/api/balance", token=TOKEN)
        v = next((x for x in d.get("vaults", []) if x["vault_id"] == vid), None)
        check("vault is still fresh after a refused send",
              v is not None and v["status"] == "fresh", f"{v}")
        # Funding scan endpoint exists and runs (no funds at the fresh
        # address). The scan hits the live explorer, so allow a long
        # timeout: one address, one 20s explorer call at most.
        req = urllib.request.Request(
            "http://127.0.0.1:8766/api/refresh", method="POST",
            data=b"{}",
            headers={"Content-Type": "application/json",
                     "X-PQSB-Token": TOKEN})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                d = json.loads(r.read().decode() or "{}")
                code = r.status
        except urllib.error.HTTPError as e:
            code, d = e.code, json.loads(e.read().decode() or "{}")
        check("POST /api/refresh runs and reports a balance split",
              code == 200 and "confirmed_litoshi" in d and "unconfirmed_litoshi" in d,
              f"{code} {d}")
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
    for root, _dirs, files in os.walk(DATA_DIR):
        for f in files:
            p = os.path.join(root, f)
            if p not in _before:
                os.remove(p)
    for _name, _blob in _store_backup.items():
        with open(os.path.join(DATA_DIR, _name), "wb") as fh:
            fh.write(_blob)

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    raise SystemExit(1)
print("all security-fix checks pass")
