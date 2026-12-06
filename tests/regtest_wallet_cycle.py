#!/usr/bin/env python3
"""Wallet regtest cycle — drives the REAL wallet server API end-to-end.

Fresh regtest node (check.Node), wallet server on 127.0.0.1:8765 with a
test-only password. All funds are worthless regtest coins.

Cycle:
  1. Receive: POST /api/receive (regtest) -> fresh level-80 vault A.
     Fund it 1,000,000 litoshis from the node, mine 1 block.
  2. Exact send: POST /api/send 998,000 to a node address (fee 2,000,
     no change). Poll the job until built, broadcast the saved hex via
     the node, mine 1, verify 1 confirmation, retire vault A.
  3. Change send: vault B funded 1,000,000; send 500,000, change
     498,000 to a fresh vault C. Same broadcast/mine/verify; verify
     the change output pays vault C on-chain and mark C funded.
  4. Cancel: vault D funded 1,000,000; start a send via the API, cancel
     it immediately, wait for the job to end cancelled, verify the vault
     is still unspent on-chain and no spend was broadcast.

Results are printed as JSON lines and written to regtest_results.json
next to this file. Nothing here touches mainnet or testnet.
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
sys.path.insert(0, WALLET)
sys.path.insert(0, PORT)
sys.path.insert(0, os.path.join(WALLET, "web"))

from qsb2 import check
from qsb2.tx import parse_tx

os.environ["LITECOIN_BIN"] = os.path.expanduser(
    "~/workspace/pqsb-ltc/litecoin-core-0.21.4/bin")
PASSWORD = "regtest-wallet-test-password"
# The server now requires a token on every /api call: the same
# derivation as web/server.py (SHA-256 of "pqsb-api-token-v1:" + password).
TOKEN = hashlib.sha256(
    b"pqsb-api-token-v1:" + PASSWORD.encode()).hexdigest()
API = "http://127.0.0.1:8765"
RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "regtest_results.json")
results: dict = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def log(**kw):
    print(json.dumps(kw), flush=True)


def api(method, path, body=None):
    req = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 "X-PQSB-Token": TOKEN})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read().decode())


def wait_job(job_id, timeout=1800):
    t0 = time.time()
    while time.time() - t0 < timeout:
        job = api("GET", f"/api/jobs/{job_id}")["job"]
        log(job=job_id, status=job["status"],
            progress=job.get("progress"), elapsed=round(time.time() - t0))
        if job["status"] in ("built", "broadcast", "confirmed", "failed", "cancelled"):
            return job
        time.sleep(15)
    raise SystemExit(f"job {job_id} did not finish in {timeout}s")


def vault_script(address):
    # The vault's script is in the encrypted store; the server never
    # returns it, so re-derive the P2WSH spk from the lock via the engine
    # store is not possible here — instead find the funding vout by
    # matching the funding tx outputs against the address via the node.
    return None


def fund_vault(node, vault_addr, amount_litoshi):
    fid = node.call("sendtoaddress", vault_addr, amount_litoshi / 1e8)
    node.call("generatetoaddress", 1, node.addr)
    fund_hex = node.call("gettransaction", fid)["hex"]
    fund = parse_tx(bytes.fromhex(fund_hex))
    # P2WSH spk for this address: ask the node for the address info
    spk = bytes.fromhex(node.call("getaddressinfo", vault_addr)["scriptPubKey"])
    vout = next(i for i, (v, s) in enumerate(fund.outputs) if s == spk)
    assert fund.outputs[vout][0] == amount_litoshi, fund.outputs[vout]
    return fid, vout, fund_hex


def mark_funded(vault_id, txid, vout, amount):
    sys.path.insert(0, WALLET)
    from core.wallet_core import VaultStore
    store = VaultStore(os.path.join(WALLET, "data", "vaults.json"))
    v = store.vaults[vault_id]
    v.status = "funded"
    v.funded_txid = txid
    v.funded_vout = vout
    v.amount_litoshi = amount
    # The funding tx is in a regtest block (fund_vault generates one),
    # so this funding is confirmed: the send path requires confirmed
    # funding, and the testnet driver proves the /api/refresh path
    # instead of this direct store edit.
    v.funding_confirmed = True
    store.save()


def main():
    # Start the wallet server (test password, regtest cycle only).
    env = dict(os.environ, PQSB_WALLET_PASSWORD=PASSWORD)
    server = subprocess.Popen(
        [sys.executable, os.path.join(WALLET, "web", "server.py"),
         "--host", "127.0.0.1", "--port", "8765"],
        cwd=WALLET, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    node = None
    try:
        for _ in range(60):
            try:
                print("server status:", api("GET", "/api/status")["engine"], flush=True)
                break
            except Exception:
                time.sleep(1)
        else:
            raise SystemExit("wallet server did not start")

        node = check.Node()
        log(node="started", height=node.call("getblockcount"))

        # --- 1. exact-amount send -------------------------------------
        va = api("POST", "/api/receive", {"network": "regtest"})
        log(receive_A=va["address"], vault_id=va["vault_id"])
        fid, vout, _ = fund_vault(node, va["address"], 1_000_000)
        mark_funded(va["vault_id"], fid, vout, 1_000_000)
        log(funded_A={"txid": fid, "vout": vout})
        dest = node.call("getnewaddress")
        t0 = time.time()
        job = api("POST", "/api/send", {"vault_id": va["vault_id"],
                                        "destination": dest,
                                        "amount_litoshi": 998_000})["job"]
        job = wait_job(job["job_id"])
        assert job["status"] == "built", job
        spend = job["spend"]
        results["exact_send"] = {"spend_txid": spend["txid"], "vsize": spend["vsize"],
                                 "witness_items": spend["witness_items"],
                                 "tries": spend["tries"], "seconds": spend["seconds"],
                                 "solve_wall_s": round(time.time() - t0)}
        log(exact_spend=spend["txid"], vsize=spend["vsize"], tries=spend["tries"])
        # Diagnostic: funding UTXO still unspent? funding tx confirmed?
        scan = node.call("scantxoutset", "start",
                         [{"desc": f"addr({va['address']})"}])
        log(funding_utxo_at_spend=scan)
        tma = node.call("testmempoolaccept", [spend["hex"]])[0]
        log(testmempoolaccept_exact=tma)
        assert tma["allowed"], tma
        node.call("sendrawtransaction", spend["hex"])
        blk = node.call("generatetoaddress", 1, node.addr)
        conf = node.call("getrawtransaction", spend["txid"], True, blk[0])["confirmations"]
        assert conf == 1
        results["exact_send"]["block"] = blk[0]
        results["exact_send"]["confirmations"] = conf
        from core.wallet_core import VaultStore
        store = VaultStore(os.path.join(WALLET, "data", "vaults.json"))
        store.retire(va["vault_id"], spend["txid"])
        assert va["address"] not in store.active_receive_addresses()
        results["exact_send"]["vault_retired"] = True
        log(exact_confirmed=conf, vault_A_retired=True)

        # --- 2. send with change --------------------------------------
        vb = api("POST", "/api/receive", {"network": "regtest"})
        fid, vout, _ = fund_vault(node, vb["address"], 1_000_000)
        mark_funded(vb["vault_id"], fid, vout, 1_000_000)
        dest2 = node.call("getnewaddress")
        t0 = time.time()
        job = api("POST", "/api/send", {"vault_id": vb["vault_id"],
                                        "destination": dest2,
                                        "amount_litoshi": 500_000})["job"]
        change_vault_id = job["change_vault_id"]
        assert change_vault_id, job
        job = wait_job(job["job_id"])
        assert job["status"] == "built", job
        spend = job["spend"]
        results["change_send"] = {"spend_txid": spend["txid"], "vsize": spend["vsize"],
                                  "tries": spend["tries"], "seconds": spend["seconds"],
                                  "change_vault_id": change_vault_id,
                                  "solve_wall_s": round(time.time() - t0)}
        log(change_spend=spend["txid"], change_vault=change_vault_id)
        tma = node.call("testmempoolaccept", [spend["hex"]])[0]
        log(testmempoolaccept_change=tma)
        assert tma["allowed"], tma
        node.call("sendrawtransaction", spend["hex"])
        blk = node.call("generatetoaddress", 1, node.addr)
        raw = node.call("getrawtransaction", spend["txid"], True, blk[0])
        assert raw["confirmations"] == 1
        # Verify on-chain: output 1 pays the change vault, 498,000.
        store = VaultStore(os.path.join(WALLET, "data", "vaults.json"))
        change_addr = store.vaults[change_vault_id].address
        change_spk = bytes.fromhex(node.call("getaddressinfo", change_addr)["scriptPubKey"])
        parsed = parse_tx(bytes.fromhex(spend["hex"]))
        assert parsed.outputs[1] == (498_000, change_spk), parsed.outputs
        store.retire(vb["vault_id"], spend["txid"])
        cv = store.vaults[change_vault_id]
        cv.status = "funded"; cv.funded_txid = spend["txid"]
        cv.funded_vout = 1; cv.amount_litoshi = 498_000
        store.save()
        assert change_addr in store.active_receive_addresses()
        assert store.balance_litoshi() == 498_000
        results["change_send"]["block"] = blk[0]
        results["change_send"]["change_onchain_verified"] = True
        results["change_send"]["change_address"] = change_addr
        log(change_confirmed=1, change_vault_funded=True,
            balance_litoshi=store.balance_litoshi())

        # --- 3. cancel before broadcast -------------------------------
        vd = api("POST", "/api/receive", {"network": "regtest"})
        fid, vout, _ = fund_vault(node, vd["address"], 1_000_000)
        mark_funded(vd["vault_id"], fid, vout, 1_000_000)
        dest3 = node.call("getnewaddress")
        job = api("POST", "/api/send", {"vault_id": vd["vault_id"],
                                        "destination": dest3,
                                        "amount_litoshi": 100_000})["job"]
        cancelled = api("POST", f"/api/jobs/{job['job_id']}/cancel")
        log(cancel_requested=job["job_id"], immediate_status=cancelled["job"]["status"])
        # The solve runs to completion in the background even after
        # cancel (solver subprocess cannot be interrupted mid-run); the
        # cancel flag is honoured before broadcast. Wait for the
        # post-solve marker so we prove the full path, not just the
        # immediate status flip.
        # Timeout is 3600 s: owner tries are geometrically distributed
        # (mean ~3.7B, ~7 min at ~9M tries/s), and the 2026-12-06 run
        # drew ~1790 s on this step — an 1800 s wait expired 11 s
        # before the solve finished. 3600 s covers ~8.5x the mean.
        t0 = time.time()
        while time.time() - t0 < 3600:
            job = api("GET", f"/api/jobs/{job['job_id']}")["job"]
            if job.get("cancelled_after_solve"):
                break
            time.sleep(15)
        else:
            raise SystemExit("cancelled job never finished its solve")
        assert job["status"] == "cancelled", job
        assert job.get("spend"), "cancelled job should still have solved (proof the solve ran)"
        # Security fix: the signed hex must be deleted on cancel — the
        # job keeps the txid (public once broadcast, and here never
        # broadcast) but no raw hex, and the spend hex file is gone.
        assert "hex" not in job["spend"], job
        hex_path = os.path.join(WALLET, "data", "spends",
                                f"spend-{job['spend']['txid']}.hex")
        assert not os.path.exists(hex_path), hex_path
        # And the vault must be restored to funded (not left "spending").
        sys.path.insert(0, WALLET)
        from core.wallet_core import VaultStore
        store = VaultStore(os.path.join(WALLET, "data", "vaults.json"))
        assert store.vaults[vd["vault_id"]].status == "funded", \
            store.vaults[vd["vault_id"]]
        # No orphan change vault may survive a cancelled send: the
        # change vault id recorded on the job must be gone from the
        # store (VaultRecord has no back-reference; the job is the link).
        change_id = job.get("change_vault_id")
        assert change_id, job
        assert change_id not in store.vaults, \
            store.vaults.get(change_id)
        # Nothing was broadcast: the built txid is not in the mempool.
        assert job["spend"]["txid"] not in node.call("getrawmempool"), job
        # Vault D must still be unspent on-chain: its funding UTXO is
        # still in the node's UTXO set.
        scan = node.call("scantxoutset", "start",
                         [{"desc": f"addr({vd['address']})"}])
        assert any(int(round(u["amount"] * 1e8)) == 1_000_000
                   for u in scan["unspents"]), scan
        assert "spend_txid" not in job or not job.get("spend_txid")
        results["cancel"] = {"job_id": job["job_id"], "status": "cancelled",
                             "vault_still_unspent": True}
        log(cancel_verified=True)
        results["status"] = "ALL REGTEST STEPS PASSED"
    finally:
        if node is not None:
            node.stop()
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
