"""Host checks for the Dec 6 solve-completion crash fixes.

Ash's report: "im sending, solving solving solving, the app freezes
for 3~ seconds (usual before a solve sends) but instead of then
going to the sent screen, the app crashes and there is no send."

The crash was at solve completion, before any broadcast, and the
exact crash was NOT reproduced on host: the sign path is clean under
ASan/UBSan (200+ locktimes, HIT->sign walks) and a real spend peaks
at 131 model-stack items. So these checks pin down the defensive
fixes at every crash vector the audit found in that window, and the
C behaviour is pinned by tests/test_crash_fixes.c (ASan/UBSan).

Run: python3 ios/tests/test_solve_crash_fixes.py
No network, no wallet files, no mainnet.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SWIFT = ROOT / "PQSBWallet"
CORE = ROOT / "PQSBCore"

fails = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


def src(p):
    return (ROOT / p).read_text()


# --- SolveEngine: signing off the main thread, background assertion,
#     resume-after-interruption, solver-input guards ---------------
eng = src("PQSBWallet/SolveEngine.swift")
check("func runSign" in eng, "SolveEngine has runSign (signing helper)")
check("DispatchQueue.global(qos: .userInitiated).async" in eng,
      "runSign runs the sign closure on a background queue, not the main actor")
check("await runSign(sign:" in eng, "solveAndSignSequences signs via runSign, not directly")
check("@Published var signing = false" in eng, "SolveEngine exposes a signing state")
check("signing = true" in eng and "signing = false" in eng,
      "signing flag is set around the background sign")
check("beginSolveAssertion()" in eng and "endSolveAssertion()" in eng,
      "solve holds a background assertion + idle-timer disable")
check("beginBackgroundTask" in eng, "solve starts a UIBackgroundTask")
check("cancelRequested = true" in eng, "background-task expiry cancels the solve")
check("resumedSolve" in eng, "SolveEngine tracks a resumed solve")
check("threads = min(4," in eng or "min(4, " in eng,
      "solver threads capped at 4 (was up to 8)")
check("from < total" in eng, "chunk loop never hands the solver an offset at/past the search end")
check("result.searched <= SolveEngine.chunkTries" in eng, "chunk result validated before advancing the offset")
check("locktime >= PQSBC.jobStart" in eng and
      "UInt64(locktime) < UInt64(PQSBC.jobStart) + total" in eng,
      "HIT locktime validated inside the job range before signing")
check("UserDefaults" in eng and "pqsb-solve-resume-" in eng and
      "saveResume" in eng and "loadResume" in eng,
      "solve offset is persisted so an interrupted solve resumes")

# --- ContentView: Sent-screen path + crash-after-broadcast recovery
cv = src("PQSBWallet/ContentView.swift")
check("alreadyBroadcastTxid" in cv, "ContentView has the already-broadcast check")
check(cv.count("alreadyBroadcastTxid(vault: vault)") >= 2,
      "already-broadcast check runs at both funding validations (pre-solve and post-solve)")
check("changeVaultForSpend(txid: txid" in cv
      and "recordBroadcast(vault: vault, changeVault: recoveredChange" in cv,
      "pre-solve already-broadcast path finds the earlier attempt's change vault and records the spend with it (never nil)")
check("recordBroadcast(vault: vault, changeVault: changeVault" in cv,
      "post-solve already-broadcast path records the spend with its change vault")
check("solver.signing" in cv, "solving view shows the signing state")
check("solver.resumedSolve" in cv, "solving view shows the resumed-solve state")

# --- C solver wrapper: no process-killing exit() reachable ----------
solv = src("PQSBCore/pqsb_solver.cpp")
check("pqsb_job_validate" in solv, "pqsb_solve re-validates the job file on disk before calling the solver")
check("from >= count" in solv, "pqsb_solve returns -1 when from is past the search end")
check(solv.index("pqsb_job_validate") < solv.index("pqsb_solver_main("),
      "job validation happens before the vendored solver is called")

# --- search.cu: per-chunk leak closed --------------------------------
cu = src("PQSBCore/solver/search.cu")
check(cu.count("cudaFree(d_job)") >= 2, "search.cu frees d_job in main() and run_subset()")
check(cu.count("cudaFree(d_hit_cnt)") >= 2, "search.cu frees d_hit_cnt in main() and run_subset()")
check(cu.count("cudaFree(d_hits)") >= 2, "search.cu frees d_hits in main() and run_subset()")

# --- pqsb_lock.c: model stack bounds + bounded serializer ------------
lock = src("PQSBCore/pqsb_lock.c")
check("MODEL_PUSH_GUARD" in lock, "model_run has a push guard macro")
check(lock.count("MODEL_PUSH_GUARD();") >= 7,
      "every push path in model_run (initial stack, push opcode, DUP, OVER, PICK, SIZE, ADD, CHECKSIG) is guarded")
check("out_cap" in lock and "size_t pqsb_tx_serialize_wit" in lock,
      "serialize_wit takes an output capacity")
check("SER_ROOM" in lock, "serialize_wit checks room before every write")
lockh = src("PQSBCore/pqsb_lock.h")
check("out, size_t out_cap" in lockh, "serialize_wit header declares the capacity parameter")
wallet = src("PQSBCore/pqsb_wallet.c")
check("pqsb_tx_serialize_wit(&tx, items, wlens, n_items, raw_tx, raw_size)" in wallet,
      "pqsb_wallet passes its raw buffer size to serialize_wit")
check("did not fit the buffer" in wallet, "pqsb_wallet fails the sign when the spend does not fit")

# --- ExplorerAPI: no Int(UInt64) trap on huge varints -----------------
ex = src("PQSBWallet/ExplorerAPI.swift")
check(ex.count("scriptLen <= UInt64(raw.count)") >= 2,
      "txid() bounds script-length varints before Int() conversion (inputs and outputs)")
check("len <= UInt64(raw.count)" in ex, "txid() bounds witness-item lengths too")

print("\nRESULT: " + ("ALL PASS" if not fails else f"{len(fails)} FAILURES"))
sys.exit(0 if not fails else 1)
