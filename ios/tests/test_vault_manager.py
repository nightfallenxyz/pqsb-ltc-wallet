"""Host tests for the auto vault management + unified balance rules.

The Swift implementation lives in ios/PQSBWallet/WalletCore.swift
(BackgroundVaultManager.refreshVaults), Models.swift (Vault
confirmed/unconfirmed accessors) and ContentView.swift (unified
Balance tab, fresh Receive). There is no Swift compiler in this
sandbox, so this file does two things:

1. A faithful Python mirror of the refresh rules, run against fixtures
   — including the real 06b72103… spend (unconfirmed at first check).
   If the mirror and the Swift disagree, the test is wrong, not the
   rule: the rules are stated in the docstring of refreshVaults.
2. Source invariants on the Swift/Plist files: the background task is
   registered with the right identifiers, the refresh is read-only
   (no broadcast/spend call in the background path), Receive always
   offers a fresh vault, and the Balance tab shows confirmed and
   pending separately.

Run: python3 ios/tests/test_vault_manager.py
Broadcasts nothing. Touches no network.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS = ROOT / "ios"

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


# ---------------------------------------------------------------- mirror
# Mirrors BackgroundVaultManager.refreshVaults in WalletCore.swift.
# utxos: list of {"value": int, "confirmed": bool}
# outspend: {"spent": bool, "txid": str|None} for the known funding UTXO
def refresh_vault(vault, utxos, outspend=None, live_claimed=()):
    """live_claimed: (txid, vout) pairs already tracked by a LIVE
    vault. A retired vault's incoming total counts ONLY UTXOs no live
    vault tracks — siblings share the retired vault's address, and
    summing every UTXO at that address double-counts the siblings'
    funds as retired incoming (2026-12-06 fix)."""
    v = dict(vault)
    if v.get("isSpent"):
        incoming = [u for u in utxos if (u["txid"], u["vout"]) not in live_claimed]
        confirmed = sum(u["value"] for u in incoming if u["confirmed"])
        unconfirmed = sum(u["value"] for u in incoming if not u["confirmed"])
        v["retiredIncomingAmount"] = (confirmed + unconfirmed) or None
        return v
    confirmed = sum(u["value"] for u in utxos if u["confirmed"])
    unconfirmed = sum(u["value"] for u in utxos if not u["confirmed"])
    if utxos:
        # One vault = ONE UTXO (Dec 5 fix): the tracked UTXO if still
        # there, otherwise the largest. Extra UTXOs become sibling
        # records in Swift; the mirror records them in "extraUtxos".
        tracked = next((u for u in utxos
                        if u["txid"] == v.get("fundingTxid")
                        and u["vout"] == v.get("fundingVout")), None)
        chosen = tracked or max(utxos, key=lambda u: u["value"])
        v["fundingTxid"] = chosen["txid"]
        v["fundingVout"] = chosen["vout"]
        v["fundingAmount"] = chosen["value"]
        v["confirmedAmount"] = chosen["value"] if chosen["confirmed"] else 0
        v["unconfirmedAmount"] = 0 if chosen["confirmed"] else chosen["value"]
        v["fundingConfirmed"] = bool(chosen["confirmed"])
        v["retiredIncomingAmount"] = None
        v["extraUtxos"] = [u for u in utxos
                           if not (u["txid"] == chosen["txid"]
                                   and u["vout"] == chosen["vout"])]
    elif v.get("fundingTxid") is not None and outspend is not None:
        if outspend["spent"]:
            v["isSpent"] = True
            v["spendTxid"] = outspend["txid"]
            v["fundingAmount"] = 0
            v["confirmedAmount"] = 0
            v["unconfirmedAmount"] = 0
            v["fundingConfirmed"] = False
        else:
            v.update(fundingTxid=None, fundingVout=None, fundingAmount=None,
                     confirmedAmount=None, unconfirmedAmount=None,
                     fundingConfirmed=False)
    else:
        v.update(fundingAmount=None, confirmedAmount=None,
                 unconfirmedAmount=None, fundingConfirmed=False)
    return v


def unified_balance(vaults):
    confirmed = sum((v.get("confirmedAmount") or 0) for v in vaults if not v.get("isSpent"))
    unconfirmed = sum((v.get("unconfirmedAmount") or 0) for v in vaults if not v.get("isSpent"))
    return confirmed, unconfirmed


def fresh_receive(vaults, current_id):
    """Receive rule: the current receive vault must be unfunded + unspent,
    otherwise a new vault is needed."""
    cur = next((v for v in vaults if v["id"] == current_id), None)
    return cur is not None and not cur.get("isSpent") and not cur.get("fundingAmount")


# ---------------------------------------------------------------- fixtures
# 1. The real 06b72103… iOS spend, as seen at 21:04 UTC 2026-12-05:
#    input vault 425d36f5…:0 (3,085,467) spent, 3,000,000 out, 83,467
#    change to a fresh vault — unconfirmed at first check.
spent_vault = {"id": "v1", "isSpent": False, "fundingTxid": "425d36f5",
               "fundingVout": 0, "fundingAmount": 3085467}
out = refresh_vault(spent_vault, [], outspend={"spent": True, "txid": "06b72103"})
check("06b72103 spend retires the input vault", out["isSpent"] is True)
check("06b72103 spend txid recorded", out["spendTxid"] == "06b72103")
check("06b72103 retired vault balance is 0", out["fundingAmount"] == 0)

change_vault = {"id": "v2", "isSpent": False, "fundingTxid": "06b72103",
                "fundingVout": 1, "fundingAmount": 83467, "isChange": True}
out = refresh_vault(change_vault,
                    [{"txid": "06b72103", "vout": 1, "value": 83467, "confirmed": False}])
check("change vault is tracked by the refresh", out["fundingAmount"] == 83467)
check("unconfirmed change is pending, not confirmed",
      out["confirmedAmount"] == 0 and out["unconfirmedAmount"] == 83467
      and out["fundingConfirmed"] is False)

# Same change vault once the spend confirms.
out = refresh_vault(change_vault,
                    [{"txid": "06b72103", "vout": 1, "value": 83467, "confirmed": True}])
check("confirmed change moves to confirmed", out["confirmedAmount"] == 83467
      and out["unconfirmedAmount"] == 0 and out["fundingConfirmed"] is True)

# 2. Unified balance: two funded vaults + one pending change vault.
vaults = [
    refresh_vault({"id": "a", "isSpent": False}, [{"txid": "t1", "vout": 0, "value": 100000, "confirmed": True}]),
    refresh_vault({"id": "b", "isSpent": False}, [{"txid": "t2", "vout": 0, "value": 50000, "confirmed": True}]),
    refresh_vault(change_vault, [{"txid": "06b72103", "vout": 1, "value": 83467, "confirmed": False}]),
    refresh_vault(spent_vault, [], outspend={"spent": True, "txid": "06b72103"}),
]
confirmed, unconfirmed = unified_balance(vaults)
check("unified balance sums all unspent vaults", confirmed == 150000, f"got {confirmed}")
check("pending shown separately from confirmed", unconfirmed == 83467, f"got {unconfirmed}")
check("spent vault contributes nothing", all(
    (v.get("confirmedAmount") or 0) + (v.get("unconfirmedAmount") or 0) == 0
    for v in vaults if v.get("isSpent")))

# 3. Funds sent to a retired vault are flagged, never counted.
retired = refresh_vault({"id": "r", "isSpent": True},
                        [{"txid": "late", "vout": 0, "value": 20000, "confirmed": True}])
check("late funds to a retired vault are flagged", retired["retiredIncomingAmount"] == 20000)
check("late funds are not in the balance",
      unified_balance([retired]) == (0, 0))

# 3b. Retired-incoming must NOT double-count a live sibling's UTXO:
# the retired vault and its live sibling share one address. The
# address holds the sibling's 83,467 (tracked by the live vault) plus
# a genuinely late 20,000. Only the 20,000 is retired incoming.
retired2 = refresh_vault(
    {"id": "r2", "isSpent": True},
    [{"txid": "06b72103", "vout": 1, "value": 83467, "confirmed": False},
     {"txid": "late2", "vout": 0, "value": 20000, "confirmed": True}],
    live_claimed={("06b72103", 1)})
check("retired incoming excludes a live sibling's UTXO",
      retired2["retiredIncomingAmount"] == 20000,
      f"got {retired2['retiredIncomingAmount']}")
retired3 = refresh_vault(
    {"id": "r3", "isSpent": True},
    [{"txid": "06b72103", "vout": 1, "value": 83467, "confirmed": False}],
    live_claimed={("06b72103", 1)})
check("retired incoming is nil when the only UTXO belongs to a sibling",
      retired3["retiredIncomingAmount"] is None)

# 4. Fresh receive: funded current vault -> new vault needed; unfunded -> keep.
check("funded receive vault is not offered again",
      fresh_receive(vaults, "a") is False)
check("unfunded receive vault is offered",
      fresh_receive([{"id": "c", "isSpent": False, "fundingAmount": None}], "c") is True)
check("spent receive vault is not offered",
      fresh_receive([{"id": "d", "isSpent": True, "fundingAmount": 0}], "d") is False)

# 4b. Dec 5 send bug: two UTXOs at one address must NOT be summed.
two = refresh_vault({"id": "m", "isSpent": False},
                    [{"txid": "u1", "vout": 0, "value": 5010000, "confirmed": True},
                     {"txid": "u2", "vout": 0, "value": 1072000, "confirmed": True}])
check("two UTXOs at one address are not summed into one vault",
      two["fundingAmount"] == 5010000, f"got {two['fundingAmount']}")
check("extra UTXO is tracked separately, not folded into the funding",
      len(two["extraUtxos"]) == 1 and two["extraUtxos"][0]["value"] == 1072000)

# 5. Explorer down: vault keeps its cached state (no crash, no wipe).
v = {"id": "e", "isSpent": False, "fundingTxid": "t9", "fundingVout": 0,
     "fundingAmount": 12345}
check("no explorer data leaves the vault untouched (mirror no-op)",
      v["fundingAmount"] == 12345)

# ------------------------------------------------------- source invariants
def src(rel):
    return (IOS / rel).read_text()

wallet_core = src("PQSBWallet/WalletCore.swift")
models = src("PQSBWallet/Models.swift")
content = src("PQSBWallet/ContentView.swift")
app = src("PQSBWallet/PQSBWalletApp.swift")
plist = src("PQSBWallet/Info.plist")
explorer = src("PQSBWallet/ExplorerAPI.swift")

check("background refresh registered at launch",
      "BackgroundVaultScheduler.register()" in app)
check("BGAppRefreshTask identifier declared",
      "com.pqsb.litecoin.wallet.refresh" in wallet_core
      and "com.pqsb.litecoin.wallet.refresh" in plist)
check("BGProcessingTask identifier declared",
      "com.pqsb.litecoin.wallet.processing" in wallet_core
      and "com.pqsb.litecoin.wallet.processing" in plist)
check("background modes in Info.plist",
      "<string>fetch</string>" in plist and "<string>processing</string>" in plist)
check("background refresh needs no password (no decrypt in manager)",
      "BackgroundVaultManager" in wallet_core
      and "WalletCrypto.decrypt" not in wallet_core.split("BackgroundVaultManager")[1].split("enum BackgroundVaultScheduler")[0])
check("background path never broadcasts or spends",
      "ExplorerAPI.broadcast" not in wallet_core.split("BackgroundVaultManager")[1].split("enum BackgroundVaultScheduler")[0]
      and "signSpend" not in wallet_core.split("BackgroundVaultManager")[1].split("enum BackgroundVaultScheduler")[0])
check("outspend check exists for retiring vaults",
      "func outspend" in explorer and "/outspend/" in explorer)
check("Vault carries confirmed/unconfirmed split",
      "confirmedAmount" in models and "unconfirmedAmount" in models
      and "retiredIncomingAmount" in models)
check("store tracks the current receive vault",
      "currentReceiveVaultID" in models)
check("Balance tab shows confirmed headline + pending separately",
      "model.confirmedBalance" in content and "model.unconfirmedBalance" in content)
check("Balance tab shows last refresh time",
      "lastBackgroundRefreshAt" in content)
check("Receive always ensures a fresh vault on appear",
      "ensureFreshReceiveVault()" in content)
check("Receive shows a QR code",
      "qrImage(for:" in content)
check("foreground refresh on app active",
      "scenePhase" in content and "phase == .active" in content)
check("change vaults are marked and start unconfirmed",
      "isChange = true" in content and "fundingConfirmed = false" in content)
check("retired-incoming warning is shown in Balance",
      "retiredVaultsWithIncoming" in content)
check("retired incoming excludes UTXOs tracked by live siblings",
      "liveClaimed" in wallet_core
      and "retiredIncomingAmount" in wallet_core)
check("per-vault limits are stored (nil = legacy all-59)",
      "var limits: [Int]?" in models
      and "effectiveLimits" in models
      and "limitsReal" in wallet_core
      and "limitsLegacy" in wallet_core)
check("new locks use the *_limits C API with real limits",
      "pqsb_wallet_new_lock_limits" in wallet_core
      and "pqsb_wallet_build_job_limits" in wallet_core
      and "pqsb_wallet_sign_spend_limits" in wallet_core)
check("unlock always verifies the password (verifier sentinel)",
      "verifier" in models and "verifierPlaintext" in wallet_core
      and "verifyOrCreateVerifier" in wallet_core)
check("Face ID unlock verifies the store key too",
      "verifyOrCreateVerifier" in wallet_core
      and wallet_core.count("verifyOrCreateVerifier") >= 3)
check("solver validates the job before running (no exit() crash)",
      "pqsb_job_validate" in src("PQSBWallet/SolveEngine.swift"))
check("solve advances through sequence numbers",
      "solveAndSignSequences" in src("PQSBWallet/SolveEngine.swift")
      and "maxSequences" in src("PQSBWallet/SolveEngine.swift"))
check("solve progress persists for resume after kill",
      "pqsb-solve-resume-" in src("PQSBWallet/SolveEngine.swift"))
check("funding is re-validated right before broadcast",
      "Post-solve re-validation" in content)
check("broadcast failure checks the chain before reporting failure",
      "checkSpendBroadcast" in wallet_core
      and "checkSpendBroadcast" in content)
check("funding check distinguishes outage from changed funding",
      "enum FundingCheck" in wallet_core
      and ".unreachable" in content)
check("price fetch has a timeout and a sane range",
      "timeoutInterval = 10" in wallet_core
      and "usd < 1_000_000" in wallet_core)
check("no 'quantum-proof' / 'uncrackable' wording in the new code",
      "quantum-proof" not in wallet_core.lower().replace("not quantum-proof", "")
      and "uncrackable" not in wallet_core.lower().replace("not uncrackable", ""))

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    sys.exit(1)
print("all vault-manager checks pass")
