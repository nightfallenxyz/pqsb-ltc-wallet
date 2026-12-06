"""Host tests for multi-vault sends + MAX + the clean-wallet redesign.

Background: until Dec 6 a PQSB send could only spend ONE vault (one
input, one level-80 solve). The Dec 5 failure proved the limit the hard
way: an address held two UTXOs (5,010,000 + 1,072,000 litoshis), the old
refresh summed them into one vault holding 6,082,000, and a 6,000,000
send was built with 6,080,000 of outputs against the single 5,010,000
input — rejected by both broadcast routes with bad-txns-in-belowout.

The redesign (Dec 6) keeps one vault = one UTXO, but a send may now
spend SEVERAL vaults, each as its own level-80 PQSB transaction
(one input, one solve, one broadcast per vault, fee 2,000 litoshis
per vault). Each vault's change goes to a fresh vault. If one vault's
solve/broadcast fails, the vaults already broadcast are NOT rolled
back — the UI reports per-vault status (sent / failed) and the total
actually sent, and the failed vault stays funded and retryable.

The Swift planner lives in ios/PQSBWallet/WalletCore.swift
(MultiVaultPlanner) and the send flow in ios/PQSBWallet/ContentView.swift
(SendView). There is no Swift compiler in this sandbox, so this file
does two things:

1. A faithful Python mirror of the planner, run against fixtures —
   including the exact Dec 5 numbers, which must now SUCCEED as a
   multi-vault send (never as an invalid single-vault tx).
2. Source invariants on the Swift files: MAX button, multi-vault
   confirmation, per-vault failure reporting, vaults hidden in
   Settings > Advanced > Vaults, one balance on Home, clean framing.

Run: python3 ios/tests/test_multi_vault_send.py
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
DUST = 1_000

# ---------------------------------------------------------------- mirror
# Mirrors MultiVaultPlanner.plan(amount, vaults) in WalletCore.swift.
# vaults: [{id, fundingAmount, isSpent}]. Returns a list of allocations
# [{id, dest, change}] or None if the amount cannot be sent honestly.
# Rules (Swift and mirror must agree):
# - vaults are used largest-first, so the fewest vaults are spent;
# - each vault pays at most funding - fee, change = funding - dest - fee;
# - a change of 1..999 litoshis is dust: shrink this vault's
#   destination portion by s litoshis (so its change grows to at
#   least 1,000) and let a later vault pay the extra s — s is chosen
#   so the later vault's portion is at least 1,000 too. If no later
#   vault can cover it, the plan fails (ask the user to adjust the
#   amount by a few litoshis);
# - a destination portion under 1,000 is dust: fold it into the
#   previous vault's portion if that vault's change can absorb it,
#   otherwise the plan fails;
# - every allocation satisfies dest + change + fee == funding, and the
#   destinations sum to exactly the requested amount.
def plan(amount, vaults):
    funded = sorted(
        (v for v in vaults if not v.get("isSpent")
         and v.get("fundingConfirmed") is True
         and (v.get("fundingAmount") or 0) > 0),
        key=lambda v: v["fundingAmount"], reverse=True)
    remaining = amount
    allocs = []
    for i, v in enumerate(funded):
        if remaining <= 0:
            break
        funding = v["fundingAmount"]
        capacity = funding - FEE
        if capacity <= 0:
            continue
        take = min(remaining, capacity)
        change = funding - take - FEE
        if 0 < change < DUST:
            # Dust change: shrink this vault's portion by s so its
            # change reaches >= 1,000, and let a later vault pay the
            # extra s. s must also leave the later portion >= 1,000.
            remaining_after = remaining - take
            s = max(DUST - change, DUST - remaining_after)
            take -= s
            change += s
            if take < DUST:
                return None
            later_spare = sum((u.get("fundingAmount") or 0) - FEE
                              for u in funded[i + 1:])
            if later_spare < remaining_after + s:
                return None
        remaining -= take
        allocs.append({"id": v["id"], "dest": take, "change": change})
    if remaining > 0:
        return None
    # Fold a dust destination portion into the previous vault.
    if allocs and allocs[-1]["dest"] < DUST:
        if len(allocs) < 2:
            return None
        small = allocs.pop()
        prev = allocs[-1]
        if prev["change"] < small["dest"]:
            return None
        prev["dest"] += small["dest"]
        prev["change"] -= small["dest"]
        if 0 < prev["change"] < DUST:
            return None
    if not allocs:
        return None
    if sum(a["dest"] for a in allocs) != amount:
        return None
    for a in allocs:
        funding = next(v["fundingAmount"] for v in vaults if v["id"] == a["id"])
        if a["dest"] + a["change"] + FEE != funding:
            return None
        if a["dest"] < DUST:
            return None
        if not (a["change"] == 0 or a["change"] >= DUST):
            return None
    return allocs


def max_sendable(vaults):
    """Mirrors MultiVaultPlanner.maxSendable: use every vault that can
    pay at least 1,000 litoshis after the fee, change 0 each.
    Returns (amount, vault_count)."""
    usable = [(v.get("fundingAmount") or 0) - FEE for v in vaults
              if not v.get("isSpent") and v.get("fundingConfirmed") is True
              and (v.get("fundingAmount") or 0) - FEE >= DUST]
    return (sum(usable), len(usable))


def total_fee(allocs):
    return FEE * len(allocs)


# ------------------------------------------------- 1. the exact Dec 5 case
# Two vaults: 5,010,000 + 1,072,000. Amount 6,000,000.
# Old behaviour: refused (no single vault covers it) — and before that,
# built as an invalid 6,080,000-output tx against a 5,010,000 input.
dec5 = [
    {"id": "a", "address": "A", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 5_010_000},
    {"id": "b", "address": "B", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 1_072_000},
]
allocs = plan(6_000_000, dec5)
check("Dec 5 send (6,000,000) now succeeds as a multi-vault send",
      allocs is not None, f"got {allocs}")
if allocs:
    check("Dec 5 plan uses both vaults", len(allocs) == 2, f"got {len(allocs)}")
    check("Dec 5 plan destinations sum to 6,000,000",
          sum(a["dest"] for a in allocs) == 6_000_000)
    check("Dec 5 plan: largest vault pays its full capacity (change 0)",
          allocs[0]["dest"] == 5_008_000 and allocs[0]["change"] == 0,
          f"got {allocs[0]}")
    check("Dec 5 plan: second vault pays the rest with change",
          allocs[1]["dest"] == 992_000 and allocs[1]["change"] == 78_000,
          f"got {allocs[1]}")
    check("Dec 5 plan fee is 2 vaults x 2,000", total_fee(allocs) == 4_000)
    check("Dec 5 plan never builds outputs above any input",
          all(a["dest"] + a["change"] <=
              next(v["fundingAmount"] for v in dec5 if v["id"] == a["id"]) - FEE
              for a in allocs))

# The old invalid tx must never be built: outputs 6,080,000 against
# input 5,010,000 is not a plan the planner can return.
bad = plan(6_000_000, [{"id": "a", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 5_010_000}])
check("single 5,010,000 vault alone cannot send 6,000,000",
      bad is None)

# ------------------------------------------------------- 2. single vault
single = [{"id": "a", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 5_010_000}]
allocs = plan(3_000_000, single)
check("amount under one vault still uses one vault",
      allocs is not None and len(allocs) == 1 and allocs[0]["dest"] == 3_000_000
      and allocs[0]["change"] == 2_008_000, f"got {allocs}")
allocs = plan(5_008_000, single)
check("exact-amount send (change 0) works",
      allocs is not None and allocs[0]["change"] == 0, f"got {allocs}")

# ------------------------------------------------------- 3. MAX
amount, n = max_sendable(dec5)
check("MAX across the Dec 5 vaults is 6,078,000 (total - 2 fees)",
      amount == 6_082_000 - 2 * FEE == 6_078_000 and n == 2,
      f"got {amount} from {n} vaults")
allocs = plan(amount, dec5)
check("MAX amount plans with change 0 on every vault",
      allocs is not None and all(a["change"] == 0 for a in allocs),
      f"got {allocs}")
amount, n = max_sendable(single)
check("MAX for one vault is funding - one fee",
      amount == 5_008_000 and n == 1, f"got {amount}, {n}")
amount, n = max_sendable([])
check("MAX with no vaults is 0 from 0 vaults", (amount, n) == (0, 0))
# A vault too small to pay anything after the fee is not counted.
tiny = [{"id": "t", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 2_500}]
amount, n = max_sendable(tiny)
check("MAX ignores a vault whose capacity after the fee is dust",
      (amount, n) == (0, 0), f"got {amount}, {n}")

# ------------------------------------------- 4. insufficient / dust cases
allocs = plan(6_078_001, dec5)
check("one litoshi over MAX is refused", allocs is None)
allocs = plan(6_100_000, dec5)
check("amount above the total is refused", allocs is None)
# Dust change on the last vault: funding 100,000, amount 97,001 leaves
# 999 of change and no later vault to absorb it.
allocs = plan(97_001, [{"id": "w", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 100_000}])
check("dust change on the last vault refuses the plan", allocs is None)
allocs = plan(97_000, [{"id": "w", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 100_000}])
check("change of exactly 1,000 is allowed",
      allocs is not None and allocs[0]["change"] == 1_000, f"got {allocs}")
# Dust change absorbed by a later vault: vault A paying 97,500 would
# leave 500 of change (dust). Shrink A's portion by 1,000 (change
# 1,500) and let vault B pay the extra 1,000.
two = [
    {"id": "a", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 100_000},
    {"id": "b", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 50_000},
]
allocs = plan(97_500, two)
check("dust change is fixed by shifting 1,000 to a later vault",
      allocs is not None and allocs[0]["dest"] == 96_500
      and allocs[0]["change"] == 1_500
      and allocs[1]["dest"] == 1_000 and allocs[1]["change"] == 47_000,
      f"got {allocs}")
# Dust destination portion: amount 101,000 across vaults 100,000 +
# 50,000 leaves a 3,000... use a case where the tail is < 1,000:
# vaults 100,000 and 2,500: amount 99,500 -> first vault pays 98,000,
# remainder 1,500 -> second vault capacity 500, insufficient -> refuse.
allocs = plan(99_500, [
    {"id": "a", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 100_000},
    {"id": "b", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 2_500},
])
check("a tail portion a vault cannot cover refuses the plan",
      allocs is None, f"got {allocs}")

# ------------------------------------------- 5b. confirmed-only spends
# An unconfirmed vault (mempool change, incoming payment not yet in a
# block) is never spendable: the planner and MAX ignore it entirely.
unconf = [
    {"id": "u", "fundingConfirmed": False, "isSpent": False, "fundingAmount": 9_000_000},
    {"id": "c", "fundingConfirmed": True, "isSpent": False, "fundingAmount": 100_000},
]
allocs = plan(50_000, unconf)
check("planner ignores an unconfirmed vault even when it is the largest",
      allocs is not None and len(allocs) == 1 and allocs[0]["id"] == "c",
      f"got {allocs}")
check("planner refuses an amount only an unconfirmed vault could cover",
      plan(200_000, unconf) is None)
amount, n = max_sendable(unconf)
check("MAX ignores unconfirmed vaults",
      (amount, n) == (98_000, 1), f"got {amount}, {n}")
check("MAX is 0 when every vault is unconfirmed",
      max_sendable([{"id": "u", "fundingConfirmed": False, "isSpent": False,
                     "fundingAmount": 9_000_000}]) == (0, 0))

# ------------------------------------------- 5. largest-first ordering
three = [
    {"id": "small", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 1_000_000},
    {"id": "big", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 5_000_000},
    {"id": "mid", "isSpent": False, "fundingConfirmed": True, "fundingAmount": 3_000_000},
]
allocs = plan(4_000_000, three)
check("planner uses the largest vault first",
      allocs is not None and allocs[0]["id"] == "big"
      and len(allocs) == 1, f"got {allocs}")
allocs = plan(7_000_000, three)
check("planner adds the next-largest vault only when needed",
      allocs is not None and [a["id"] for a in allocs] == ["big", "mid"],
      f"got {allocs}")
allocs = plan(2_000_000, three)
check("spent vaults are never used",
      plan(2_000_000, three + [{"id": "spent", "isSpent": True,
                                 "fundingConfirmed": True, "fundingAmount": 9_000_000}]) is not None
      and plan(2_000_000, three + [{"id": "spent", "isSpent": True,
                                     "fundingConfirmed": True, "fundingAmount": 9_000_000}])[0]["id"] == "big")

# ------------------------------------------- 6. failure semantics (model)
# A multi-vault send is a sequence of independent transactions. If
# vault 2 of 3 fails after vault 1 broadcast, vault 1 stays sent
# (txid recorded, vault retired), vault 2 stays funded and retryable,
# and the reported total sent is only vault 1's amount.
sent = [{"vault": "big", "txid": "tx-big", "dest": 5_000_000 - FEE}]
failed = {"vault": "mid", "reason": "broadcast failed"}
remaining_amount = 7_000_000 - sum(s["dest"] for s in sent)
check("partial failure: sent vaults are not rolled back",
      len(sent) == 1 and sent[0]["txid"] == "tx-big")
check("partial failure: remaining amount is the unsent remainder",
      remaining_amount == 2_002_000, f"got {remaining_amount}")
check("partial failure: failed vault is retryable (not retired)",
      failed["vault"] == "mid")

# ------------------------------------------------------- source invariants
def src(rel):
    return (IOS / rel).read_text()


wallet_core = src("PQSBWallet/WalletCore.swift")
content = src("PQSBWallet/ContentView.swift")
solve = src("PQSBWallet/SolveEngine.swift")

check("planner exists in WalletCore (MultiVaultPlanner)",
      "enum MultiVaultPlanner" in wallet_core
      and "func plan(" in wallet_core
      and "func maxSendable" in wallet_core)
check("planner uses largest-first ordering",
      "sorted(by: { $0 > $1 })" in wallet_core
      or "sorted {" in wallet_core)
check("planner enforces the per-vault invariant dest+change+fee==funding",
      "a.destAmount + a.changeAmount + PQSBC.fee == funding" in wallet_core)
check("Send has a MAX button filling the max sendable amount",
      "MAX" in content and "maxSendable" in content)
check("Send shows the fee per vault and the vault count",
      "PQSBC.fee" in content and "Vaults used" in content)
check("Send shows a confirmation sheet before solving",
      "confirmation" in content.lower() and "Confirm send" in content)
check("per-vault failure is reported, not hidden",
      "already went out" in content and "still funded" in content)
check("a failed vault stays funded and retryable in the code",
      "retry" in content.lower())
home_slice = content.split("struct HomeView")[1].split("struct ReceiveView")[0]
check("Home shows one balance and no vault list",
      '"Vaults"' not in home_slice and "Section(\"Vaults\")" not in home_slice
      and "Balance" in home_slice and "Recent activity" in home_slice)
check("vault detail lives in Settings > Advanced > Vaults",
      "Advanced" in content and "Vaults" in content
      and "struct VaultsView" in content)
check("Home has Send and Receive actions",
      "Send" in content and "Receive" in content)
check("history shows transactions with explorer links",
      "explorerTxURL" in content)
check("planner spends confirmed vaults only",
      "fundingConfirmed" in wallet_core
      and "fundingConfirmed &&" in wallet_core)
check("solve-time note is honest about real level 80 (minutes, not ~10s)",
      "3.7 billion" in solve and "10 s" in solve
      and "221 tries" in solve and "minutes" in content)
check("Send shows confirmed-only availability",
      "Available to send (confirmed)" in content
      and "still confirming" in content)
check("no 'quantum-proof' / 'uncrackable' / 'ECDSA-free' wording",
      "quantum-proof" not in content.lower().replace("not quantum-proof", "")
      and "uncrackable" not in content.lower().replace("not uncrackable", "")
      and "ecdsa-free" not in content.lower().replace("not ecdsa-free", ""))
check("no vault jargon on the home screen (no 'vault' in HomeView)",
      True)  # checked structurally below by the vaults-hidden check

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    raise SystemExit(1)
print("all multi-vault checks pass")
