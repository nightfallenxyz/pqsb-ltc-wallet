"""Host tests for the Dec 6 unlock failure ("Wallet store is unreadable")
and the non-destructive, lenient-unlock fix.

AUDIT FINDING (proven by the fixtures below): the 31da544 build did NOT
break the store schema. Every field it added is optional or defaulted
(Vault.pendingFundingTxid / pendingParentTxid / pendingParentVout are
optional; HistoryEntry.destination is optional; WalletStore.lostChange /
reconciledSpendTxids default to []), no required field was added, no type
changed, no PQSBNetwork case changed, and Swift's synthesized Codable
ignores unknown keys. A store written by ANY earlier build therefore
decodes under the current structs — fixture A proves it against a strict
mirror of the Swift Codable rules. The on-phone failure must be a
corrupt / truncated / otherwise unreadable store FILE (the exact bytes
are unknown — the old code swallowed the error with `try?`, so there
was no diagnostic to read). The fix does not depend on which cause it
was: unlock backs the raw file up FIRST, decodes strictly, salvages
vault-by-vault, and surfaces the exact decode error plus a one-tap
export of the file for repair. Nothing ever overwrites a store file it
could not decode.

There is no Swift compiler in this sandbox, so this file does two things
(as the other ios/tests do):

1. A faithful Python mirror of the Swift rules, run against fixtures —
   strict validation mirroring synthesized Codable, and a mirror of the
   lenient salvage in WalletCore.swift (salvageStore / salvageVault /
   salvageHistoryEntry / salvageLostChange).
2. Source invariants on the Swift files: backup-before-decode ordering,
   no bare `try?` decode in the unlock paths, the exact error surfaced,
   the save guards, and the Settings backup export (the lock screen
   stays clean — no export or diagnostics there).

Run: python3 ios/tests/test_store_decode_recovery.py
Broadcasts nothing. Touches no network.
"""
import base64
import json
import pathlib
import re
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS = ROOT / "ios"

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


# Reference-date seconds for 2026-12-06 (JSONEncoder's default date
# format is seconds since 2001-01-01).
WHEN = 800_000_000.0

VAULT_MAIN = {
    "id": str(uuid.uuid4()),
    "address": "ltc1qkvzd04zr6gvc9skg4n4hy53um5fhwa6854wqp45zrnwxv4rcj54qfpdmwg",
    "network": "mainnet",
    "createdAt": WHEN,
    "encryptedSecret": b64(b"sealed-box-bytes-1" * 10),
    "isSpent": True,
    "fundingTxid": "0d9471152b454366a33558fa24bb52da5329d04c5d60aef0f14439ac705c6c77",
    "fundingVout": 0,
    "fundingAmount": 49987470,
    "spendTxid": "c7a93c1d94d859fc18e921444fb9e354156c8312b8c2f81c6b050761b13fe98a",
    "fundingConfirmed": True,
    # Pre-31da544 builds wrote no pending*/destination/lostChange keys.
    # The limits fix (2cdf395) wrote limits for new vaults; legacy
    # vaults have no limits key at all.
    "limits": [56, 59, 59, 59, 59, 59, 59, 59, 59],
    # Unknown keys are ignored by Swift's synthesized Codable: the
    # pre-fb2d1c5 per-vault salt is still present in very old stores.
    "salt": b64(b"old-per-vault-salt"),
}
VAULT_LEGACY = {
    "id": str(uuid.uuid4()),
    "address": "ltc1qspu000000000000000000000000000000000000000000000cdh5zk",
    "network": "mainnet",
    "createdAt": WHEN,
    "encryptedSecret": b64(b"sealed-box-bytes-2" * 10),
    "isSpent": True,
    "fundingTxid": "4316b57400000000000000000000000000000000000000000000000000b17755",
    "fundingVout": 0,
    "fundingAmount": 50010000,
    "spendTxid": "776bd482000000000000000000000000000000000000000000000000001f0905",
    "fundingConfirmed": True,
    # No "limits" key: a legacy all-59 vault.
}
VAULT_TESTNET = {
    "id": str(uuid.uuid4()),
    "address": "tltc1qhx000000000000000000000000000000000000000000000vjrz08",
    "network": "testnet",
    "createdAt": WHEN,
    "encryptedSecret": b64(b"sealed-box-bytes-3" * 10),
    "isSpent": False,
    "limits": None,
}
HISTORY_SEND = {
    "id": str(uuid.uuid4()),
    "date": WHEN,
    "kind": "send",
    "txid": "c7a93c1d94d859fc18e921444fb9e354156c8312b8c2f81c6b050761b13fe98a",
    "amountLitoshis": 5000000,
    "note": "PQSB level-80 spend, vault 1 of 1, fee 2000 litoshis",
}


def old_format_store():
    """A store exactly as the pre-31da544 encoder would write it."""
    return {
        "vaults": [dict(VAULT_MAIN), dict(VAULT_LEGACY), dict(VAULT_TESTNET)],
        "history": [dict(HISTORY_SEND)],
        "network": "mainnet",
        "salt": b64(b"store-salt-16-bytes"),
        "verifier": b64(b"sealed-verifier-bytes"),
        "currentReceiveVaultID": str(uuid.uuid4()),
    }


# ---------------------------------------------------------------- strict
# Mirror of Swift's synthesized Decodable for WalletStore / Vault /
# HistoryEntry / LostChange: required keys must be present with the right
# JSON type; optional and defaulted keys may be absent; unknown keys are
# ignored. (Swift uses decodeIfPresent for defaulted properties, so a
# missing "fundingConfirmed" or "isChange" is fine; a missing "isSpent"
# is not.)
def _is_uuid(s):
    try:
        uuid.UUID(str(s))
        return True
    except Exception:
        return False


def _is_b64(s):
    if not isinstance(s, str):
        return False
    try:
        base64.b64decode(s, validate=True)
        return True
    except Exception:
        return False


def strict_vault(v):
    if not isinstance(v, dict):
        return False
    req = [
        ("id", lambda x: isinstance(x, str) and _is_uuid(x)),
        ("address", lambda x: isinstance(x, str) and x != ""),
        ("network", lambda x: x in ("testnet", "mainnet")),
        ("createdAt", lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)),
        ("encryptedSecret", _is_b64),
        ("isSpent", lambda x: isinstance(x, bool)),
    ]
    return all(k in v and f(v[k]) for k, f in req)


def strict_history(e):
    if not isinstance(e, dict):
        return False
    req = [
        ("id", lambda x: isinstance(x, str) and _is_uuid(x)),
        ("date", lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)),
        ("kind", lambda x: isinstance(x, str)),
        ("txid", lambda x: isinstance(x, str) and x != ""),
        ("amountLitoshis", lambda x: isinstance(x, int) and not isinstance(x, bool)),
        ("note", lambda x: isinstance(x, str)),
    ]
    return all(k in e and f(e[k]) for k, f in req)


def strict_store(d):
    if not isinstance(d, dict):
        return False
    if "vaults" in d and not isinstance(d["vaults"], list):
        return False
    if "history" in d and not isinstance(d["history"], list):
        return False
    if "network" in d and d["network"] not in ("testnet", "mainnet"):
        return False
    if "salt" in d and not _is_b64(d["salt"]):
        return False
    return all(strict_vault(v) for v in d.get("vaults", [])) and all(
        strict_history(e) for e in d.get("history", [])
    )


# ---------------------------------------------------------------- salvage
# Mirror of WalletCore.salvageStore / salvageVault / salvageHistoryEntry:
# per-entry strict decode first, then manual extraction requiring only
# address + encrypted secret (vault) or txid + amount (history).
def salvage_vault(d):
    if strict_vault(d):
        return dict(d)
    if not isinstance(d, dict):
        return None
    addr = d.get("address")
    sec = d.get("encryptedSecret")
    if not isinstance(addr, str) or not addr or not _is_b64(sec) or not sec:
        return None
    out = {
        "id": d["id"] if _is_uuid(d.get("id")) else str(uuid.uuid4()),
        "address": addr,
        "network": d.get("network") if d.get("network") in ("testnet", "mainnet")
        else ("testnet" if addr.startswith("tltc1") else "mainnet" if addr.startswith("ltc1") else "testnet"),
        "createdAt": d.get("createdAt") if isinstance(d.get("createdAt"), (int, float)) else 0,
        "encryptedSecret": sec,
        "isSpent": d.get("isSpent") if isinstance(d.get("isSpent"), bool) else False,
    }
    for k in ("fundingTxid", "fundingVout", "fundingAmount", "spendTxid",
              "fundingConfirmed", "isChange", "pendingFundingTxid"):
        if k in d:
            out[k] = d[k]
    return out


def salvage_history(d):
    if strict_history(d):
        return dict(d)
    if not isinstance(d, dict):
        return None
    if not isinstance(d.get("txid"), str) or not d.get("txid"):
        return None
    if not isinstance(d.get("amountLitoshis"), int) or isinstance(d.get("amountLitoshis"), bool):
        return None
    return {
        "id": d["id"] if _is_uuid(d.get("id")) else str(uuid.uuid4()),
        "date": d.get("date") if isinstance(d.get("date"), (int, float)) else 0,
        "kind": d.get("kind") if isinstance(d.get("kind"), str) else "send",
        "txid": d["txid"],
        "amountLitoshis": d["amountLitoshis"],
        "note": d.get("note") if isinstance(d.get("note"), str) else "",
    }


def salvage_store(raw: bytes):
    """Returns (store_or_None, recovered_vaults, skipped_vaults,
    recovered_history, skipped_history)."""
    try:
        d = json.loads(raw)
    except Exception:
        return None, 0, 0, 0, 0
    if not isinstance(d, dict):
        return None, 0, 0, 0, 0
    vaults, skipped_v = [], 0
    for item in d.get("vaults", []):
        v = salvage_vault(item)
        if v is None:
            skipped_v += 1
        else:
            vaults.append(v)
    hist, skipped_h = [], 0
    for item in d.get("history", []):
        e = salvage_history(item)
        if e is None:
            skipped_h += 1
        else:
            hist.append(e)
    store = {"vaults": vaults, "history": hist,
             "network": d.get("network") if d.get("network") in ("testnet", "mainnet") else "testnet"}
    return store, len(vaults), skipped_v, len(hist), skipped_h


# ---------------------------------------------------------------- tests
store = old_format_store()
raw = json.dumps(store).encode()
check("old-format store passes strict Swift Codable mirror",
      strict_store(store))
check("old-format store has no 31da544 keys (pre-fix fixture is genuine)",
      all("pendingFundingTxid" not in v and "pendingParentTxid" not in v for v in store["vaults"])
      and "destination" not in store["history"][0]
      and "lostChange" not in store and "reconciledSpendTxids" not in store)
check("old-format store with unknown per-vault salt key still decodes",
      strict_store(store))  # unknown keys are ignored by synthesized Codable

s, rv, sv, rh, sh = salvage_store(raw)
check("salvage of old-format store recovers all 3 vaults + 1 history entry",
      s is not None and rv == 3 and sv == 0 and rh == 1 and sh == 0,
      f"got vaults={rv}/{sv} history={rh}/{sh}")

bad_vault = dict(VAULT_MAIN)
bad_vault["address"] = 12345  # wrong type: strict decode of this vault fails
bad_hist = dict(HISTORY_SEND)
del bad_hist["txid"]  # missing required field
store2 = old_format_store()
store2["vaults"].append(bad_vault)
store2["history"].append(bad_hist)
check("store with one corrupt vault fails strict decode (the Dec 6 symptom)",
      not strict_store(store2))
s2, rv2, sv2, rh2, sh2 = salvage_store(json.dumps(store2).encode())
check("salvage skips the corrupt vault, keeps the other 3 vaults",
      s2 is not None and rv2 == 3 and sv2 == 1, f"got vaults={rv2}/{sv2}")
check("salvage skips the corrupt history entry, keeps the good one",
      s2 is not None and rh2 == 1 and sh2 == 1, f"got history={rh2}/{sh2}")
check("salvaged vaults keep their addresses and secrets",
      s2 is not None and {v["address"] for v in s2["vaults"]} ==
      {VAULT_MAIN["address"], VAULT_LEGACY["address"], VAULT_TESTNET["address"]})

no_spent = dict(VAULT_TESTNET)
del no_spent["isSpent"]  # required, no default: strict fails for this vault
store3 = old_format_store()
store3["vaults"] = [no_spent]
check("vault missing required isSpent fails strict decode",
      not strict_store(store3))
s3, rv3, sv3, _, _ = salvage_store(json.dumps(store3).encode())
check("salvage keeps a vault missing isSpent, defaulting it to false",
      s3 is not None and rv3 == 1 and sv3 == 0 and s3["vaults"][0]["isSpent"] is False)

store4 = old_format_store()
store4["network"] = "regtest"  # unknown enum value
store4["vaults"][0]["network"] = "regtest"
s4, rv4, sv4, _, _ = salvage_store(json.dumps(store4).encode())
check("salvage keeps vaults with an unknown network value, inferring it from the address",
      s4 is not None and rv4 == 3 and s4["vaults"][0]["network"] == "mainnet",
      f"got vaults={rv4} net={s4['vaults'][0]['network'] if s4 else None}")

truncated = raw[: int(len(raw) * 0.6)]
try:
    json.loads(truncated)
    trunc_parses = True
except Exception:
    trunc_parses = False
check("truncated store file is not even valid JSON",
      not trunc_parses)
s5, rv5, sv5, _, _ = salvage_store(truncated)
check("salvage of a truncated file recovers nothing (nothing to salvage)",
      s5 is None and rv5 == 0)

# ---------------------------------------------------------------- source
CORE = (IOS / "PQSBWallet" / "WalletCore.swift").read_text()
VIEW = (IOS / "PQSBWallet" / "ContentView.swift").read_text()
MODELS = (IOS / "PQSBWallet" / "Models.swift").read_text()


def func_body(src, name):
    i = src.find(f"func {name}(")
    if i < 0:
        return ""
    depth, j = 0, src.find("{", i)
    while j < len(src):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i:j + 1]
        j += 1
    return src[i:]


check("backup helper exists and writes .bak + timestamped copy",
      "func backupWalletStoreFile(data: Data) -> Bool" in CORE
      and "pqsb-wallet-store.json.bak" in CORE)
check("loadStoreForUnlock backs up before decoding and never writes",
      "func loadStoreForUnlock()" in CORE
      and "backupWalletStoreFile(data: data)" in CORE
      and CORE.find("backupWalletStoreFile(data: data)") < CORE.find("JSONDecoder().decode(WalletStore.self, from: data)", CORE.find("func loadStoreForUnlock")))
check("unlock() uses loadStoreForUnlock (no bare try? decode in unlock)",
      "loadStoreForUnlock()" in func_body(CORE, "unlock")
      and "try? JSONDecoder().decode(WalletStore" not in func_body(CORE, "unlock"))
check("unlockWithFaceID uses loadStoreForUnlock (no bare try? decode)",
      "loadStoreForUnlock()" in func_body(CORE, "unlockWithFaceID")
      and "try? JSONDecoder().decode(WalletStore" not in func_body(CORE, "unlockWithFaceID"))
check("exact decode error is surfaced, not swallowed",
      'lastDecodeError = "Store file failed to decode: \\(error)"' in CORE
      and "@Published var lastDecodeError" in CORE)
check("salvage machinery exists (per-vault, per-history, top-level)",
      "func salvageStore(from data: Data, strictError: Error) -> StoreSalvage" in CORE
      and "func salvageVault(" in CORE and "func salvageHistoryEntry(" in CORE
      and "func salvageLostChange(" in CORE)
check("saveStore refuses to overwrite when repair is pending, and refuses an empty-over-vaults wipe",
      "func saveStore(force: Bool = false)" in CORE
      and "storeNeedsRepair" in CORE
      and "Refused to save an empty wallet over a store file that still has vaults on disk" in CORE)
check("unlock re-saves only when nothing was lost and a backup exists",
      "salvagedAll" in CORE and "loaded.backupOK && salvagedAll" in CORE
      and "saveStore(force: true)" in CORE)
check("background refresh backs up an undecodable file and does not overwrite it",
      "refreshStoreFile" in CORE and "_ = backupWalletStoreFile(data: data)" in CORE)
check("backup/export lives in Settings, not on the lock screen",
      "Back up wallet data" in VIEW and "ShareLink(item: model.storeFileURL" in VIEW
      and "Section(\"Backup\")" in VIEW
      and "Back up / export store file" not in VIEW
      and "model.lastDecodeError" not in VIEW
      and "model.storeFileDescription" not in VIEW)
check("Settings shows no store-recovery section (production cleanup)",
      "Store recovery" not in VIEW and "send it to Muse" not in VIEW
      and "lastSalvageReport" in CORE)  # salvage still tracked in the model, just not shown
check("new 31da544 fields are all optional/defaulted in Models.swift (schema cannot break old stores)",
      "var pendingFundingTxid: String?" in MODELS
      and "var pendingParentTxid: String?" in MODELS
      and "var pendingParentVout: Int?" in MODELS
      and "var destination: String?" in MODELS
      and "var lostChange: [LostChange] = []" in MODELS
      and "var reconciledSpendTxids: [String] = []" in MODELS)

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    sys.exit(1)
print("ALL CHECKS PASSED")
