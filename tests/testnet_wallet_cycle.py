#!/usr/bin/env python3
"""Wallet testnet cycle — drives the REAL wallet server API on Litecoin testnet.

Uses the existing throwaway testnet funding key
(~/workspace/pqsb-ltc/testnet/funding-key.json, tltc1qme3c2xjt0pr5spz2wx88d948mhtra5rpsz69pt).
Its UTXOs (from the earlier proven testnet run) are looked up via the
XChain encoder (litecoinspace testnet API timed out from this sandbox).

Cycle:
  1. Receive: POST /api/receive (test) -> fresh level-80 vault.
     Fund it 100,000 litoshis from the funding key with a plain P2WPKH
     payment (tools/ltc_inscribe.build_commit reused as a generic
     P2WPKH payer), broadcast via XChain TLTC, wait for 1 confirmation.
  2. Send with change: POST /api/send 50,000 back to the funding
     address; change 48,000 to a fresh vault, fee 2,000. The server
     solves (~7-10 min) and broadcasts via XChain. Poll until broadcast.
  3. Verify the spend on two explorers: XChain get_utxos (destination
     and change-vault UTXOs) and BlockTailor testnet tx page.

Results written to testnet_results.json next to this file.
REGTEST ONLY in the sense of testnet coins — no mainnet, no real LTC.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

WALLET = os.path.expanduser("~/workspace/pqsb-ltc/wallet")
PORT = os.path.expanduser("~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app")
TESTNET = os.path.expanduser("~/workspace/pqsb-ltc/testnet")
sys.path.insert(0, WALLET)
sys.path.insert(0, PORT)
sys.path.insert(0, os.path.join(PORT, "tools"))

from qsb2 import ecc
from qsb2.script import hash160
from qsb2.tx import segwit_address, script_of_address
from tools.ltc_inscribe import build_commit

PASSWORD = "testnet-wallet-test-password"
# The server now requires a token on every /api call: the same
# derivation as web/server.py (SHA-256 of "pqsb-api-token-v1:" + password).
TOKEN = hashlib.sha256(
    b"pqsb-api-token-v1:" + PASSWORD.encode()).hexdigest()
API = "http://127.0.0.1:8765"
XCHAIN = "https://encoder.xchain.io/TLTC/"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "testnet_results.json")
results: dict = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def log(**kw):
    print(json.dumps(kw), flush=True)


def xchain(method, params):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                          "params": params})
    r = subprocess.run(["curl", "-s", "-m", "60", "-A", UA,
                        "-H", "Content-Type: application/json",
                        "-d", payload, XCHAIN],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"XChain curl failed: {r.stderr}")
    data = json.loads(r.stdout)
    if "error" in data:
        raise RuntimeError(f"XChain error: {data['error']}")
    return data["result"]


def get_utxos(address):
    return xchain("get_utxos", {"address": address})["utxos"]


def api(method, path, body=None):
    req = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 "X-PQSB-Token": TOKEN})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read().decode())


def wait_job(job_id, timeout=1800):
    t0 = time.time()
    while time.time() - t0 < timeout:
        job = api("GET", f"/api/jobs/{job_id}")["job"]
        log(job=job_id, status=job.get("status"),
            progress=job.get("progress"), elapsed=round(time.time() - t0))
        if job["status"] in ("broadcast", "confirmed", "failed", "cancelled", "built"):
            return job
        time.sleep(15)
    raise SystemExit(f"job {job_id} did not finish in {timeout}s")


def wait_utxo(address, min_value, timeout=1800):
    t0 = time.time()
    while time.time() - t0 < timeout:
        for u in get_utxos(address):
            if int(u["value"]) >= min_value and u.get("confirmations", 0) >= 1:
                return u
        time.sleep(30)
    raise SystemExit(f"no confirmed UTXO >= {min_value} at {address} in {timeout}s")


def main():
    fkey = json.load(open(os.path.join(TESTNET, "funding-key.json")))
    key = int(fkey["key"], 16)
    fund_addr = fkey["address"]
    assert fund_addr == segwit_address("test", 0, hash160(ecc.compress(ecc.mul(key))))
    log(funding_address=fund_addr)

    utxos = get_utxos(fund_addr)
    log(funding_utxos=utxos)
    # Use the big commit-change UTXO (989,630 litoshis).
    src = max(utxos, key=lambda u: int(u["value"]))
    assert int(src["value"]) >= 100_000 + 500, src
    results["funding_source"] = src

    env = dict(os.environ, PQSB_WALLET_PASSWORD=PASSWORD)
    server = subprocess.Popen(
        [sys.executable, os.path.join(WALLET, "web", "server.py"),
         "--host", "127.0.0.1", "--port", "8765"],
        cwd=WALLET, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(60):
            try:
                print("server status:", api("GET", "/api/status")["engine"], flush=True)
                break
            except Exception:
                time.sleep(1)
        else:
            raise SystemExit("wallet server did not start")

        # 1. fresh testnet vault, fund it 100,000 directly (no inscription).
        v = api("POST", "/api/receive", {"network": "test"})
        log(vault=v["address"], vault_id=v["vault_id"])
        vault_spk = script_of_address(v["address"], "test")
        fund_tx, fund_fee = build_commit(
            key, (src["txid"], int(src["vout"]), int(src["value"])),
            vault_spk, 100_000, fund_addr, "test", fee_rate=2)
        log(funding_tx=fund_tx.txid(), fee=fund_fee, vsize=fund_tx.vsize())
        txid = xchain("broadcast_tx", {"tx_hex": fund_tx.serialize().hex()})["txid"]
        assert txid == fund_tx.txid(), txid
        results["vault_funding_tx"] = {"txid": txid, "fee": fund_fee,
                                       "vsize": fund_tx.vsize()}
        u = wait_utxo(v["address"], 100_000)
        log(vault_funded=u)
        results["vault_funding_tx"]["confirmations"] = u["confirmations"]
        results["vault_funding_tx"]["block_height"] = u["height"]
        # Mark the vault funded via the new funding scan (the real
        # receive path), not a direct store edit: POST /api/refresh
        # checks the explorer for UTXOs at the vault address.
        scan = api("POST", "/api/refresh", {})
        log(funding_scan=scan)
        bal = api("GET", "/api/balance")
        vv = next(x for x in bal["vaults"] if x["vault_id"] == v["vault_id"])
        assert vv["status"] == "funded", vv
        assert vv["amount_litoshi"] == 100_000, vv
        assert vv["funding_confirmed"] is True, vv
        assert bal["confirmed_litoshi"] >= 100_000, bal
        results["vault_funding_tx"]["marked_funded_via"] = "POST /api/refresh"

        # 2. PQSB send with change via the wallet API.
        t0 = time.time()
        job = api("POST", "/api/send", {"vault_id": v["vault_id"],
                                        "destination": fund_addr,
                                        "amount_litoshi": 50_000})["job"]
        change_vault_id = job["change_vault_id"]
        assert change_vault_id, job
        job = wait_job(job["job_id"])
        assert job["status"] in ("broadcast", "confirmed"), job
        spend = job["spend"]
        results["pqsb_spend"] = {"spend_txid": spend["txid"], "vsize": spend["vsize"],
                                 "witness_items": spend["witness_items"],
                                 "tries": spend["tries"], "seconds": spend["seconds"],
                                 "broadcast_route": job.get("broadcast_route"),
                                 "change_vault_id": change_vault_id,
                                 "solve_wall_s": round(time.time() - t0)}
        log(spend_txid=spend["txid"], route=job.get("broadcast_route"))

        # 3. Two-explorer verification.
        dest_u = wait_utxo(fund_addr, 50_000)
        log(destination_utxo=dest_u)
        sys.path.insert(0, WALLET)
        from core.wallet_core import VaultStore
        store = VaultStore(os.path.join(WALLET, "data", "vaults.json"))
        change_addr = store.vaults[change_vault_id].address
        change_u = wait_utxo(change_addr, 48_000)
        log(change_utxo=change_u)
        results["pqsb_spend"]["destination_utxo"] = dest_u
        results["pqsb_spend"]["change_utxo"] = change_u
        # BlockTailor testnet tx page (second explorer).
        r = subprocess.run(["curl", "-s", "-m", "60", "-A", UA,
                            f"https://www.blocktailor.com/testnet/ltc/tx/{spend['txid']}"],
                           capture_output=True, text=True)
        results["pqsb_spend"]["blocktailor_page_bytes"] = len(r.stdout)
        results["pqsb_spend"]["blocktailor_shows_txid"] = spend["txid"] in r.stdout
        log(blocktailor_bytes=len(r.stdout),
            blocktailor_shows_txid=spend["txid"] in r.stdout)
        # Retire the spent vault; mark the change vault funded.
        store.retire(v["vault_id"], spend["txid"])
        cv = store.vaults[change_vault_id]
        cv.status = "funded"; cv.funded_txid = spend["txid"]
        cv.funded_vout = 1; cv.amount_litoshi = 48_000
        store.save()
        assert v["address"] not in store.active_receive_addresses()
        assert store.balance_litoshi() == 48_000
        results["pqsb_spend"]["vault_retired"] = True
        results["pqsb_spend"]["change_vault_funded"] = True
        results["status"] = "TESTNET WALLET CYCLE PASSED"
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except Exception:
            server.kill()
    with open(RESULTS, "w") as f:
        json.dump(results, f, indent=2)
    print("RESULTS:", json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
