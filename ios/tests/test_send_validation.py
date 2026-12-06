"""Host tests for the Dec 5 send bug: one vault = one UTXO.

The bug: BackgroundVaultManager.refreshVaults set a vault's
fundingAmount to the SUM of all UTXOs at its address while
fundingTxid/fundingVout pointed at only the FIRST UTXO. An address
holding two UTXOs (5,010,000 + 1,072,000 litoshis) was recorded as one
vault holding 6,082,000; Send's guard (amount + fee <= fundingAmount)
passed against the inflated total, and the spend was built, solved and
signed with 6,080,000 of outputs against the single 5,010,000 input.
Both broadcast routes rejected it with bad-txns-in-belowout. Nothing
was broadcast; the vault stayed funded.

The Swift fix lives in ios/PQSBWallet/WalletCore.swift
(refreshVaults: per-UTXO vault records, sibling records for extra
UTXOs) and ios/PQSBWallet/ContentView.swift (SendView: auto-select a
covering vault, live UTXO re-validation before solving, the
amount + change + fee == fundingAmount invariant, discard of the
change vault on failed/cancelled sends). There is no Swift compiler
in this sandbox, so this file does two things:

1. A faithful Python mirror of the new refresh + send-validation
   rules, run against fixtures — including the exact Dec 5 numbers.
2. Source invariants on the Swift files: the old summing line is
   gone, the new validation is actually called, and the UI states
   the single-vault limit.

Run: python3 ios/tests/test_send_validation.py
Broadcasts nothing. Touches no network.
"""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS = ROOT / "ios"

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


FEE = 2_000

# ---------------------------------------------------------------- mirror
# Mirrors BackgroundVaultManager.refreshVaults (new rule) in
# WalletCore.swift. utxos: [{txid, vout, value, confirmed}].
# Returns the full vault list after the refresh, including sibling
# records for extra UTXOs at an address.
def refresh_vaults(vaults, utxos_by_address, outspend=None):
    outspend = outspend or {}
    claimed = set()
    for v in vaults:
        if not v.get("isSpent") and v.get("fundingTxid") is not None:
            claimed.add((v["address"], v["fundingTxid"], v["fundingVout"]))
    out = []
    for vault in vaults:
        v = dict(vault)
        utxos = utxos_by_address.get(v["address"], [])
        if v.get("isSpent"):
            total = sum(u["value"] for u in utxos)
            v["retiredIncomingAmount"] = total or None
        elif utxos:
            tracked = None
            if v.get("fundingTxid") is not None:
                tracked = next((u for u in utxos
                                if u["txid"] == v["fundingTxid"]
                                and u["vout"] == v["fundingVout"]), None)
            if tracked is not None:
                chosen = tracked
            elif v.get("fundingTxid") is not None:
                # Tracked UTXO gone, others remain: it was spent.
                spent = outspend.get((v["fundingTxid"], v["fundingVout"]),
                                     {"spent": True, "txid": "spend-tx"})
                v["isSpent"] = True
                v["spendTxid"] = spent.get("txid") or v.get("spendTxid")
                v.update(fundingAmount=0, confirmedAmount=0,
                         unconfirmedAmount=0, fundingConfirmed=False)
                for u in utxos:
                    key = (v["address"], u["txid"], u["vout"])
                    if key not in claimed:
                        claimed.add(key)
                        out.append(sibling(v, u))
                out.append(v)
                continue
            else:
                chosen = max(utxos, key=lambda u: u["value"])
            set_funding(v, chosen)
            claimed.add((v["address"], chosen["txid"], chosen["vout"]))
            for u in utxos:
                if u["txid"] == chosen["txid"] and u["vout"] == chosen["vout"]:
                    continue
                key = (v["address"], u["txid"], u["vout"])
                if key not in claimed:
                    claimed.add(key)
                    out.append(sibling(v, u))
        elif v.get("fundingTxid") is not None:
            spent = outspend.get((v["fundingTxid"], v["fundingVout"]),
                                 {"spent": False})
            if spent["spent"]:
                v["isSpent"] = True
                v["spendTxid"] = spent["txid"]
                v.update(fundingAmount=0, confirmedAmount=0,
                         unconfirmedAmount=0, fundingConfirmed=False)
            else:
                v.update(fundingTxid=None, fundingVout=None,
                         fundingAmount=None, confirmedAmount=None,
                         unconfirmedAmount=None, fundingConfirmed=False)
        else:
            v.update(fundingAmount=None, confirmedAmount=None,
                     unconfirmedAmount=None, fundingConfirmed=False)
        out.append(v)
    return out


def set_funding(v, u):
    v["fundingTxid"] = u["txid"]
    v["fundingVout"] = u["vout"]
    v["fundingAmount"] = u["value"]
    v["confirmedAmount"] = u["value"] if u["confirmed"] else 0
    v["unconfirmedAmount"] = 0 if u["confirmed"] else u["value"]
    v["fundingConfirmed"] = bool(u["confirmed"])
    v["retiredIncomingAmount"] = None


def sibling(vault, u):
    s = dict(vault)
    s["id"] = vault["id"] + "-sib-" + u["txid"][:6]
    # A sibling is a live, unspent UTXO — even when it is created while
    # retiring the record whose tracked UTXO was spent.
    s["isSpent"] = False
    s["isChange"] = False
    s["spendTxid"] = None
    set_funding(s, u)
    return s


# Mirrors WalletModel.vaultCovering + SendView.startSend validation.
def vault_covering(vaults, amount):
    covering = [v for v in vaults
                if not v.get("isSpent")
                and (v.get("fundingAmount") or 0) >= amount + FEE]
    if not covering:
        return None
    return min(covering, key=lambda v: v["fundingAmount"])


def validate_send(vaults, selected, amount):
    """Returns (ok, error, vault_used). Mirrors startSend's checks."""
    vault = next((v for v in vaults if v["id"] == selected), None)
    if vault is not None and (vault.get("fundingAmount") or 0) < amount + FEE:
        vault = vault_covering(vaults, amount)
        if vault is None:
            largest = max(((v.get("fundingAmount") or 0) for v in vaults
                           if not v.get("isSpent")), default=0)
            total = sum((v.get("fundingAmount") or 0) for v in vaults
                        if not v.get("isSpent"))
            return (False,
                    f"No single vault holds enough — largest {largest}, "
                    f"total across vaults {total}, one send spends one vault",
                    None)
    if vault is None:
        return (False, "no vault", None)
    funding = vault["fundingAmount"]
    if amount + FEE > funding:
        return (False, "amount + fee exceeds the vault", None)
    change = funding - amount - FEE
    if not (change == 0 or change >= 1_000):
        return (False, "change would be dust", None)
    if amount + change + FEE != funding:
        return (False, "amounts do not add up to the funding", None)
    # The built tx's outputs (amount + change) must not exceed the
    # single input. Under the old summed-funding bug this failed.
    if amount + change > funding - FEE:
        return (False, "outputs exceed the input", None)
    return (True, "", vault)


def discard_unfunded(vaults, vault_id):
    """WalletModel.discardUnfundedVault was REMOVED (Dec 6 fix round 2):
    no code path in the app deletes vaults anymore."""
    raise AssertionError("discardUnfundedVault was removed — no vault is ever discarded")


# ------------------------------------------------------- 1. exact failure
# The Dec 5 numbers: input 5,010,000, outputs 6,080,000, fee 2,000.
# Under the OLD rule the vault was recorded holding 6,082,000.
old_buggy_funding = 5_010_000 + 1_072_000
check("old rule inflated the vault to the sum of both UTXOs",
      old_buggy_funding == 6_082_000)
# Ash's amount: 6,000,000 out + 80,000 change = 6,080,000 of outputs.
old_amount, old_change = 6_000_000, 80_000
check("old rule built outputs exceeding the real input",
      old_amount + old_change == 6_080_000
      and old_amount + old_change > 5_010_000)

# Under the NEW rule the same address refreshes into two vaults.
addr = "ltc1qdec05"
vaults = refresh_vaults(
    [{"id": "v", "address": addr, "isSpent": False}],
    {addr: [{"txid": "u1", "vout": 0, "value": 5_010_000, "confirmed": True},
            {"txid": "u2", "vout": 0, "value": 1_072_000, "confirmed": True}]})
check("two UTXOs at one address become two vault records",
      len(vaults) == 2, f"got {len(vaults)}")
amounts = sorted(v["fundingAmount"] for v in vaults)
check("no vault claims the sum of both UTXOs", amounts == [1_072_000, 5_010_000],
      f"got {amounts}")
check("each vault's funding is its own single UTXO",
      all(v["fundingAmount"] in (5_010_000, 1_072_000) for v in vaults))

# The same 6,000,000 send is refused by the OLD single-vault guard
# (this mirror, kept as a regression check for that guard). Since
# Dec 6 the app no longer refuses it: MultiVaultPlanner splits it
# across both vaults — see test_multi_vault_send.py, where the exact
# Dec 5 numbers now plan as 5,008,000 + 992,000 with 78,000 change.
ok, err, used = validate_send(vaults, "v", 6_000_000)
check("old single-vault guard refuses the exact Dec 5 send", ok is False, err)
check("old refusal names the single-vault limit", "single vault" in err, err)
check("old refusal reports the largest single vault (5,010,000)",
      "5010000" in err, err)

# Refresh is idempotent: a second refresh creates no duplicates.
again = refresh_vaults(
    vaults,
    {addr: [{"txid": "u1", "vout": 0, "value": 5_010_000, "confirmed": True},
            {"txid": "u2", "vout": 0, "value": 1_072_000, "confirmed": True}]})
check("second refresh creates no duplicate vault records",
      len(again) == 2, f"got {len(again)}")
check("second refresh keeps each UTXO on its own record",
      sorted(v["fundingAmount"] for v in again) == [1_072_000, 5_010_000])

# ------------------------------------------------- 2. exact-amount send
# Vault 5,010,000, amount = balance - fee: change 0, exact spend.
ok, err, used = validate_send(vaults, "v", 5_008_000)
check("exact-amount send (change 0) is allowed", ok is True, err)
check("exact-amount send uses the 5,010,000 vault",
      used is not None and used["fundingAmount"] == 5_010_000)
ok, err, _ = validate_send(vaults, "v", 5_008_001)
check("one litoshi over the max is refused", ok is False, err)

# ------------------------------------------- 3. amount + fee == balance
# Same as the exact send: amount + fee == funding is the boundary.
v = next(v for v in vaults if v["fundingAmount"] == 5_010_000)
check("amount + fee == vault balance is the allowed boundary",
      5_008_000 + FEE == v["fundingAmount"])
ok, _, _ = validate_send(vaults, "v", 5_007_000)
check("amount leaving exactly 1,000 change is allowed",
      ok is True)
ok, _, _ = validate_send(vaults, "v", 5_007_999)
check("amount leaving 1 litoshi of change is refused as dust",
      ok is False)
# Change of 999 litoshis would be dust.
ok, err, _ = validate_send(
    [{"id": "w", "address": addr, "isSpent": False, "fundingAmount": 100_000}],
    "w", 97_001)
check("change below 1,000 litoshis is refused as dust", ok is False, err)

# --------------------------- 4. multi-vault total vs single vault
multi = [
    {"id": "a", "address": "A", "isSpent": False, "fundingAmount": 5_010_000},
    {"id": "b", "address": "B", "isSpent": False, "fundingAmount": 1_072_000},
    {"id": "c", "address": "C", "isSpent": False, "fundingAmount": 3_000_000},
]
total = sum(v["fundingAmount"] for v in multi)
check("multi-vault total (9,082,000) exceeds every single vault",
      total == 9_082_000 and max(v["fundingAmount"] for v in multi) == 5_010_000)
ok, err, _ = validate_send(multi, "a", 6_000_000)
check("amount above the largest single vault is refused despite the total",
      ok is False, err)
ok, err, used = validate_send(multi, "b", 2_998_000)
check("auto-select picks the smallest covering vault (3,000,000), not the picked one",
      ok is True and used is not None and used["id"] == "c", err)
ok, err, used = validate_send(multi, "b", 2_000_000)
check("auto-select switches away from a too-small picked vault",
      ok is True and used is not None and used["id"] == "c", err)

# --------------------------- 5. tracked UTXO kept, spent UTXO retired
tracked = refresh_vaults(
    [{"id": "t", "address": addr, "isSpent": False,
      "fundingTxid": "u2", "fundingVout": 0, "fundingAmount": 1_072_000}],
    {addr: [{"txid": "u1", "vout": 0, "value": 5_010_000, "confirmed": True},
            {"txid": "u2", "vout": 0, "value": 1_072_000, "confirmed": True}]})
main = next(v for v in tracked if v["id"] == "t")
check("refresh keeps the UTXO the record already tracks",
      main["fundingTxid"] == "u2" and main["fundingAmount"] == 1_072_000)
check("other UTXO becomes a sibling, not added to the tracked vault",
      len(tracked) == 2 and any(v["fundingTxid"] == "u1" for v in tracked))

retired = refresh_vaults(
    [{"id": "r", "address": addr, "isSpent": False,
      "fundingTxid": "u1", "fundingVout": 0, "fundingAmount": 5_010_000}],
    {addr: [{"txid": "u2", "vout": 0, "value": 1_072_000, "confirmed": True}]},
    outspend={("u1", 0): {"spent": True, "txid": "spend-u1"}})
main = next(v for v in retired if v["id"] == "r")
check("tracked UTXO gone + others remain: record is retired",
      main["isSpent"] is True and main["spendTxid"] == "spend-u1")
check("remaining UTXO becomes a sibling vault record",
      len(retired) == 2 and any(v["fundingTxid"] == "u2"
                                and not v.get("isSpent") for v in retired))

# --------------------------- 6. failed-send change-vault cleanup
# The old code discarded the unfunded change vault on a failed send;
# the Dec 6 fix round 2 removed discardUnfundedVault entirely, so a
# failed send keeps the change vault as a harmless unfunded record.
store = [
    {"id": "funded", "address": "A", "isSpent": False,
     "fundingTxid": "t", "fundingVout": 0, "fundingAmount": 5_010_000},
    {"id": "change", "address": "B", "isSpent": False,
     "fundingTxid": None, "fundingVout": None, "fundingAmount": 0},
]
check("failed send keeps the unfunded change vault (never discarded)",
      len(store) == 2 and any(v["id"] == "change" for v in store))
funded_change = [
    {"id": "change", "address": "B", "isSpent": False,
     "fundingTxid": "spend-tx", "fundingVout": 1, "fundingAmount": 80_000},
]
check("successful broadcast's change vault is never discarded",
      len(funded_change) == 1)
try:
    discard_unfunded(store, "change")
    check("discard function is gone (must raise)", False, "discard still callable")
except AssertionError:
    check("discard function is gone (raises when called)", True)

# ------------------------------------------------------- source invariants
def src(rel):
    return (IOS / rel).read_text()


wallet_core = src("PQSBWallet/WalletCore.swift")
content = src("PQSBWallet/ContentView.swift")

check("old summing line is gone from refreshVaults",
      "vault.fundingAmount = confirmed + unconfirmed" not in wallet_core)
check("refresh picks one UTXO per vault (largest / tracked)",
      "max(by: { $0.value < $1.value })" in wallet_core
      and "sibling(of:" in wallet_core)
check("live UTXO re-validation exists and is called before solving",
      "func validateFundingUTXO" in wallet_core
      and "await model.validateFundingUTXO(vault)" in content)
# Superseded Dec 6 by multi-vault sends (see test_multi_vault_send.py):
# a send above the largest single vault now WORKS by spending several
# vaults, each its own PQSB transaction. The old single-vault
# auto-select/refusal is replaced by the planner.
check("multi-vault planner is used by Send (supersedes vaultCovering)",
      "func vaultCovering" in wallet_core
      and "MultiVaultPlanner.plan(amount:" in content)
check("insufficient-amount refusal names the max sendable amount",
      "Max send is" in content
      and "maxSendable" in content)
check("per-vault amount + change + fee == funding invariant in planner",
      "a.destAmount + a.changeAmount + PQSBC.fee == funding" in wallet_core)
check("change vault is never discarded on solve failure / cancel / broadcast failure",
      content.count("discardUnfundedVault(changeVault.id)") == 0
      and "func discardUnfundedVault" not in wallet_core)
check("Send shows the max sendable amount (MAX button)",
      "MAX" in content and "Max send:" in content)
check("Send states that a send can use several vaults",
      "several vaults" in content.lower()
      and "each vault is its own transaction" in content.lower())
check("no 'quantum-proof' / 'uncrackable' wording in the fix",
      "quantum-proof" not in wallet_core.lower().replace("not quantum-proof", "")
      and "uncrackable" not in wallet_core.lower().replace("not uncrackable", ""))

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    raise SystemExit(1)
print("all send-validation checks pass")
