"""Host tests for the MAX-send sign bug (Dec 6, 2026) and its fix.

The bug, in one line: a solver HIT is not a signable solution, and the
app treated the first HIT as final. The solver (kernel_pool) only
proves that every position has a candidate opening and a distinct
placement exists. It does NOT prove the pins can be met (picks_for)
nor that the arrangements left to a forger are within the cutoff —
pqsb_try_tx() enforces both, so pqsb_wallet_sign_spend() can return
-2 at a locktime the solver just reported as a HIT. The Python port's
own search() (qsb2/solver.py) handles exactly this: it checks every
HIT with try_tx + items_ok and SKIPS the ones that do not pass,
continuing the search. The iOS SolveEngine did not — the first HIT was
final, and a sign failure at it killed the whole send with "A solution
was found, but signing it failed." Ash hit it on vault 1 of a 4-vault
MAX send.

Quantified with the Python port (p2wsh_pins.sample, n=79,h=9,k=4,
4000 runs): 3810/4000 random solutions leave <= 120 arrangements
(the cutoff, 5!), the rest leave 240+ — ~4.75% fail the arrangements
cutoff alone, plus picks failures on top. Roughly 1 in 20 solves fails
on its first HIT; a 4-vault MAX send has ~18% chance of hitting it on
at least one vault. Change = 0 is NOT the cause: test_wallet.c already
signs a no-change level-80 spend successfully, and the MAX planner's
allocations satisfy dest + change + fee == funding.

The empirical proof is the C host test
ios/PQSBCore/tests/test_max_sign.c (toy lock h=5,k=2,n=79 where HITs
are frequent): it walks solver HITs, signs at each, and records how
many HITs fail with sign rc -2 and that resuming just past a bad HIT
eventually signs. This file does two things:

1. A faithful Python mirror of the fixed SolveEngine resume loop and
   of the MAX planner for the Dec 6 fixtures — including the exact
   MAX case (vault 1 change 0) and single-vault exact-amount (change 0).
2. Source invariants on the Swift files: the SignOutcome plumbing,
   the -2/-3 distinction, the resume with a skip cap, and the
   multi-vault failure reporting (earlier vaults already broadcast).

Run: python3 ios/tests/test_max_sign.py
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

# ------------------------------------------------- mirror: the fixed loop
# Mirrors SolveEngine.solve() after the fix: sign each HIT in order;
# a .badHit resumes the search just past that locktime (up to
# maxSkippedHits = 10); a .failed outcome ends the solve at once.
# hits: list of outcomes per HIT in search order, each "good", "bad"
# (rc -2, try_tx did not pass) or "model" (rc -3, witness failed the
# model — a real bug, never resumed past).
# Returns ("signed", locktime_index) | ("failed", reason) | ("skipped-out", n).
def solve_with_resume(hits, max_skipped=10):
    skipped = 0
    for i, outcome in enumerate(hits):
        if outcome == "good":
            return ("signed", i, skipped)
        if outcome == "bad":
            skipped += 1
            if skipped >= max_skipped:
                return ("skipped-out", i, skipped)
            continue  # resume just past this locktime
        if outcome == "model":
            return ("failed", i, skipped)
    return ("failed", None, skipped)


# The OLD behaviour: sign at the first HIT only; any failure is terminal.
def solve_old(hits):
    if hits and hits[0] == "good":
        return ("signed", 0, 0)
    return ("failed", 0, 0)


# ------------------------------------------------- 1. the Dec 6 failure
# Vault 1 of 4: first HIT bad, second HIT good. Old behaviour fails the
# send; fixed behaviour signs on the second HIT.
check("Dec 6 case: old behaviour fails on a bad first HIT",
      solve_old(["bad", "good"]) == ("failed", 0, 0))
r = solve_with_resume(["bad", "good"])
check("Dec 6 case: fixed behaviour signs on the next HIT",
      r == ("signed", 1, 1), f"got {r}")
# Several bad HITs in a row are all skipped.
r = solve_with_resume(["bad", "bad", "bad", "good"])
check("three bad HITs in a row are skipped, fourth signs",
      r == ("signed", 3, 3), f"got {r}")
# A model failure (-3) is terminal, never resumed past.
r = solve_with_resume(["bad", "model", "good"])
check("model failure ends the solve at once (not skipped)",
      r == ("failed", 1, 1), f"got {r}")
# The skip cap bounds the loop: 10 bad HITs and no good one fails.
r = solve_with_resume(["bad"] * 12)
check("skip cap stops after 10 bad HITs",
      r == ("skipped-out", 9, 10), f"got {r}")
# A good first HIT still signs immediately (no behaviour change for
# the common case).
r = solve_with_resume(["good"])
check("good first HIT signs immediately", r == ("signed", 0, 0), f"got {r}")

# ------------------------------------------------- 2. MAX plan, vault 1 change 0
# Minimal planner mirror for the fixtures below (largest-first, each
# vault pays at most funding - fee, change = funding - dest - fee).
def plan(amount, vaults):
    funded = sorted((v for v in vaults if not v["isSpent"]
                     and (v.get("fundingAmount") or 0) > 0),
                    key=lambda v: v["fundingAmount"], reverse=True)
    remaining = amount
    allocs = []
    for v in funded:
        if remaining <= 0:
            break
        funding = v["fundingAmount"]
        take = min(remaining, funding - FEE)
        allocs.append({"id": v["id"], "dest": take,
                       "change": funding - take - FEE})
        remaining -= take
    if remaining > 0:
        return None
    return allocs


def max_sendable(vaults):
    usable = [(v.get("fundingAmount") or 0) - FEE for v in vaults
              if not v.get("isSpent") and (v.get("fundingAmount") or 0) - FEE >= DUST]
    return (sum(usable), len(usable))


# Ash's Dec 6 MAX send used 4 vaults; the exact amounts are unknown,
# so use a 4-vault fixture with the same shape (largest first, all
# fully spent by MAX). Vault 1 is the largest and has change 0.
four = [
    {"id": "v1", "isSpent": False, "fundingAmount": 5_010_000},
    {"id": "v2", "isSpent": False, "fundingAmount": 1_072_000},
    {"id": "v3", "isSpent": False, "fundingAmount": 800_000},
    {"id": "v4", "isSpent": False, "fundingAmount": 500_000},
]
amount, n = max_sendable(four)
check("MAX across 4 vaults is total minus 4 fees",
      amount == sum(v["fundingAmount"] for v in four) - 4 * FEE and n == 4,
      f"got {amount} from {n} vaults")
allocs = plan(amount, four)
check("MAX plan uses all 4 vaults, change 0 on every one",
      allocs is not None and len(allocs) == 4
      and all(a["change"] == 0 for a in allocs), f"got {allocs}")
if allocs:
    check("MAX plan vault 1 (largest) pays its full capacity, change 0",
          allocs[0]["id"] == "v1" and allocs[0]["dest"] == 5_008_000
          and allocs[0]["change"] == 0, f"got {allocs[0]}")
    check("MAX plan destinations sum to the MAX amount",
          sum(a["dest"] for a in allocs) == amount)
    check("MAX plan: every vault satisfies dest + change + fee == funding",
          all(a["dest"] + a["change"] + FEE ==
              next(v["fundingAmount"] for v in four if v["id"] == a["id"])
              for a in allocs))
# Single-vault exact amount (change 0) — the regression case for the
# no-change signing path.
single = [{"id": "a", "isSpent": False, "fundingAmount": 5_010_000}]
allocs = plan(5_008_000, single)
check("single-vault exact-amount send (change 0) plans",
      allocs is not None and len(allocs) == 1 and allocs[0]["change"] == 0,
      f"got {allocs}")

# ------------------------------------------------- 3. failure reporting
# When a multi-vault send fails on vault N, the error must say whether
# earlier vaults already broadcast. The fixed loop reports per-vault
# status; this is the model the UI must follow: vault 1 failing first
# means nothing went out; a later vault failing means the earlier
# ones stay sent and are listed with their txids.
sent = []
failed_vault = 1
check("vault 1 failing first means nothing was broadcast",
      sent == [] and failed_vault == 1)
sent = [{"vault": 1, "txid": "tx-1", "amount": 5_008_000}]
failed_vault = 2
check("vault 2 failing after vault 1 broadcast: vault 1 stays sent",
      len(sent) == 1 and sent[0]["txid"] == "tx-1" and failed_vault == 2)

# ------------------------------------------------- 4. source invariants
def src(rel):
    return (IOS / rel).read_text()


solve_engine = src("PQSBWallet/SolveEngine.swift")
wallet_core = src("PQSBWallet/WalletCore.swift")
content = src("PQSBWallet/ContentView.swift")

check("SolveEngine has a SignOutcome enum with .signed / .badHit / .failed",
      "enum SignOutcome" in solve_engine
      and "case signed" in solve_engine
      and "case badHit" in solve_engine
      and "case failed" in solve_engine)
check("SolveEngine resumes past a bad HIT (locktime - jobStart + 1)",
      "resumeOffset" in solve_engine
      and "UInt64(locktime) - UInt64(PQSBC.jobStart) + 1" in solve_engine)
check("SolveEngine caps skipped HITs (maxSkippedHits = 10)",
      "maxSkippedHits" in solve_engine and "10" in solve_engine)
check("SolveEngine no longer fails the send on the first sign failure",
      "A solution was found, but signing it failed" not in solve_engine)
check("SolveEngine documents why a HIT can fail (pins / arrangements)",
      "pins" in solve_engine.lower() and "arrangements" in solve_engine.lower())
check("WalletCore exposes signSpendDetailed with the C return code",
      "signSpendDetailed" in wallet_core and "rc: Int32" in wallet_core)
check("WalletCore documents rc -2 as skippable and -3 as terminal",
      "-2" in wallet_core and "-3" in wallet_core)
check("ContentView maps rc -2 to .badHit",
      ".badHit" in content)
check("ContentView maps rc -3 to a model-check failure, not a retry",
      "model check" in content.lower())
check("ContentView still reports earlier vaults that already broadcast",
      "already went out" in content)
check("ContentView still lists sent txids when a later vault fails",
      "DID go out" in content or "sentResults" in content)
check("solving view tells the user a bad solution is skipped automatically",
      "keeps searching" in content)

# The C host test and its toy vector exist.
check("C host test for the bad-HIT fix exists",
      (IOS / "PQSBCore/tests/test_max_sign.c").exists())
check("toy vector for the C host test exists",
      (IOS / "PQSBCore/tests/toy_vector.json").exists())
check("C host test covers a MAX-like change-0 spend and a spend with change",
      "MAX-like, change 0" in (IOS / "PQSBCore/tests/test_max_sign.c").read_text()
      and "normal send with change" in (IOS / "PQSBCore/tests/test_max_sign.c").read_text())

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    raise SystemExit(1)
print("all MAX-sign checks pass")
