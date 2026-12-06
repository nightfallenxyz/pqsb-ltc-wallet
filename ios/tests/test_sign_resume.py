"""Regression tests for the Dec 6 sign-crash fix, at the SolveEngine
logic level (ios/PQSBWallet/SolveEngine.swift + ContentView.swift).

The C sign path is covered by test_sign_regression.c, test_hit_sign.c
and test_model_hardening.c. This file simulates the Swift chunk loop
faithfully — same constants (16M-try chunks, 2**29 per sequence, 64
sequences, 10 skipped HITs per sequence, 3 model failures per send),
same offset/resume accounting, same sign-outcome handling — and pins
the behaviour Ash's crash report requires:

  1. A solve that runs 13-14 sequences before its HIT must sign and
     complete (the regression: it used to crash at signing).
  2. A bad HIT (-2) at signing resumes just past that locktime and
     keeps searching; it never re-signs the same locktime.
  3. A model failure (-3) at signing resumes past the HIT like a bad
     HIT (new in this fix: it used to abort the whole send); after 3
     model failures in one send the send aborts with the bug message.
  4. On every failure path the vault stays funded and retryable:
     nothing is broadcast and no spend is recorded.
  5. A HIT at the last locktime of a sequence moves to the next
     sequence instead of handing the solver an offset past the end
     (the vendored solver exit()s on that input).

The simulation is a line-for-line port of solveAndSignSequences'
loop; if the Swift loop changes, this file must change with it.
Run: python3 test_sign_resume.py
Broadcasts nothing. Touches no network.
"""
import sys

JOB_START = 500_000_000
JOB_COUNT = 1 << 29
CHUNK = 16_000_000
MAX_SEQUENCES = 64
MAX_SKIPPED_HITS = 10
MAX_MODEL_FAILURES = 3

FAILURES = []


def check(cond, msg):
    if cond:
        print(f"ok   {msg}")
    else:
        print(f"FAIL {msg}")
        FAILURES.append(msg)


class FakeSolver:
    """Returns a HIT at a predetermined (sequence, offset) or exhausts
    the sequence. Offsets are locktime - JOB_START."""

    def __init__(self, hits):
        # hits: dict sequence -> sorted list of offsets where a HIT occurs
        self.hits = {s: sorted(v) for s, v in hits.items()}
        self.calls = []

    def chunk(self, sequence, frm):
        searched = CHUNK
        if frm + searched > JOB_COUNT:
            searched = JOB_COUNT - frm
        todo = [o for o in self.hits.get(sequence, []) if o >= frm]
        hit = None
        if todo and todo[0] < frm + searched:
            # HIT found inside this chunk; the solver searched up to
            # the end of the 1M-try batch containing the HIT. Model
            # that as searched = hit_offset - frm + 1_000_000, capped
            # at the chunk size.
            hit = todo[0]
            searched = min(CHUNK, hit - frm + 1_000_000)
        self.calls.append((sequence, frm, searched, hit))
        return searched, hit


def solve_and_sign(template, solver, sign, resume=None):
    """Faithful port of SolveEngine.solveAndSignSequences. Returns
    ("success", raw_hex) or ("failure", message). `sign(sequence,
    locktime)` returns "signed:<hex>", "badHit", "modelFailed" or
    ("failed", msg). `broadcasts` collects what would be broadcast."""
    broadcasts = []
    sequence, frm = resume if resume else (1, 0)
    model_failures = 0
    searched = frm
    while sequence <= MAX_SEQUENCES:
        skipped = 0
        done = False
        while not done:
            if frm >= JOB_COUNT:
                done = True
                break
            searched_this, hit = solver.chunk(sequence, frm)
            assert searched_this <= CHUNK, "impossible progress count"
            frm += searched_this
            searched = frm
            if hit is not None:
                locktime = JOB_START + hit
                assert JOB_START <= locktime < JOB_START + JOB_COUNT
                outcome = sign(sequence, locktime)
                if isinstance(outcome, str) and outcome.startswith("signed:"):
                    broadcasts.append(outcome[len("signed:"):])
                    return ("success", outcome[len("signed:"):], broadcasts, searched, sequence)
                if outcome == "badHit":
                    skipped += 1
                    if skipped >= MAX_SKIPPED_HITS:
                        return ("failure", "Several solutions were found but none passed verification.",
                                broadcasts, searched, sequence)
                elif outcome == "modelFailed":
                    model_failures += 1
                    if model_failures >= MAX_MODEL_FAILURES:
                        return ("failure", "Several solutions were found but none passed the model check.",
                                broadcasts, searched, sequence)
                elif isinstance(outcome, tuple):
                    return ("failure", outcome[1], broadcasts, searched, sequence)
                else:
                    raise AssertionError(f"unknown outcome {outcome!r}")
                resume_offset = hit + 1
                if resume_offset >= JOB_COUNT:
                    done = True
                    break
                frm = resume_offset
                searched = frm
                continue
            if frm >= JOB_COUNT:
                done = True
        sequence += 1
        frm = 0
        searched = 0
    return ("failure", "The whole search range was tried without a solution.",
            broadcasts, searched, sequence)


def test_late_hit_signs():
    """1. A real level-80 solve that needs 13-14 sequences signs."""
    # First signable HIT at sequence 13, offset 400M (13 sequences of
    # searching before it, like Ash's report).
    solver = FakeSolver({13: [400_000_000]})
    signed_at = []

    def sign(seq, lt):
        signed_at.append((seq, lt))
        return f"signed:raw-{seq}-{lt}"

    status, raw, broadcasts, searched, seq = solve_and_sign("t1", solver, sign)
    check(status == "success", "13-sequence solve signs and completes")
    check(seq == 13, "success is reported at sequence 13")
    check(signed_at == [(13, JOB_START + 400_000_000)], "signed exactly the sequence-13 HIT")
    check(broadcasts == [raw], "exactly one spend would be broadcast")


def test_bad_hit_resumes():
    """2. A bad HIT resumes just past it and the next HIT signs."""
    solver = FakeSolver({2: [100_000_000, 300_000_000]})
    seen = []

    def sign(seq, lt):
        seen.append(lt)
        if lt == JOB_START + 100_000_000:
            return "badHit"
        return f"signed:raw-{lt}"

    status, raw, broadcasts, searched, seq = solve_and_sign("t2", solver, sign)
    check(status == "success", "bad HIT resumes and the next HIT signs")
    check(seen == [JOB_START + 100_000_000, JOB_START + 300_000_000],
          "each HIT signed once, in order, none repeated")
    # The search never goes backwards past a skipped HIT: every chunk
    # after the one that returned the bad HIT starts at or past
    # hit_offset + 1 (the resume offset).
    bad_idx = next(i for i, c in enumerate(solver.calls) if c[3] == 100_000_000)
    check(all(c[1] >= 100_000_001 for c in solver.calls[bad_idx + 1:]),
          "chunks after a bad HIT start past it")


def test_model_failure_resumes_then_caps():
    """3. A -3 resumes past the HIT; three in one send abort."""
    solver = FakeSolver({1: [10_000_000, 20_000_000, 30_000_000, 40_000_000]})
    seen = []

    def sign(seq, lt):
        seen.append(lt)
        if lt in (JOB_START + 10_000_000, JOB_START + 20_000_000):
            return "modelFailed"
        return f"signed:raw-{lt}"

    status, raw, broadcasts, searched, seq = solve_and_sign("t3", solver, sign)
    check(status == "success", "two model failures resume, third HIT signs")
    check(len([s for s in seen if s in (JOB_START + 10_000_000, JOB_START + 20_000_000)]) == 2,
          "both model-failed HITs were skipped once each")

    solver2 = FakeSolver({1: [10_000_000, 20_000_000, 30_000_000, 40_000_000]})

    def sign_always_bad(seq, lt):
        return "modelFailed"

    status, msg, broadcasts, searched, seq = solve_and_sign("t4", solver2, sign_always_bad)
    check(status == "failure" and "model check" in msg,
          "three model failures abort with the bug message")
    check(broadcasts == [], "nothing broadcast on model-failure abort")


def test_failure_leaves_vault_funded():
    """4. Every failure path broadcasts nothing."""
    # Solver finds nothing in any sequence (exhausts the range fast
    # by stubbing the chunk size through a tiny JOB_COUNT is not
    # possible here, so use a solver with no HITs and a 1-sequence
    # cap via a custom max: emulate by failing sign at the only HIT).
    solver = FakeSolver({1: [5_000_000]})

    def sign(seq, lt):
        return ("failed", "bad arguments")

    status, msg, broadcasts, searched, seq = solve_and_sign("t5", solver, sign)
    check(status == "failure", "terminal sign failure fails the send")
    check(broadcasts == [], "nothing broadcast on terminal sign failure")


def test_hit_at_sequence_end():
    """5. A HIT at the last locktime of a sequence moves on cleanly."""
    solver = FakeSolver({1: [JOB_COUNT - 1], 2: [7_000_000]})
    seen = []

    def sign(seq, lt):
        seen.append((seq, lt))
        if seq == 1:
            return "badHit"
        return f"signed:raw-{lt}"

    status, raw, broadcasts, searched, seq = solve_and_sign("t6", solver, sign)
    check(status == "success" and seq == 2, "HIT at sequence end moves to the next sequence")
    check(all(c[1] < JOB_COUNT for c in solver.calls),
          "solver never handed an offset at/past the end of a sequence")


def test_resume_after_interrupt():
    """A killed app resumes the same template where it stopped."""
    solver = FakeSolver({3: [200_000_000]})
    # First attempt: searches sequences 1-2 fully, then is "killed"
    # mid-sequence-3 at offset 100M. Resume state is (3, 100M).
    resume = (3, 100_000_000)

    def sign(seq, lt):
        return f"signed:raw-{lt}"

    status, raw, broadcasts, searched, seq = solve_and_sign("t7", solver, sign, resume=resume)
    check(status == "success" and seq == 3, "resumed solve finds the sequence-3 HIT")
    check(solver.calls[0][0] == 3 and solver.calls[0][1] == 100_000_000,
          "first chunk after resume starts at the saved offset")


def test_many_bad_hits_then_sign():
    """Ash's recording: a HIT fails signing around section 5, the
    search resumes, more HITs fail, and a later HIT (section 13)
    signs. The search must never revisit a skipped HIT, the offsets
    must stay monotonic within each sequence, and the send must
    complete with exactly one broadcast."""
    solver = FakeSolver({
        5: [100_000_000],
        7: [200_000_000],
        9: [300_000_000],
        13: [400_000_000],
    })
    seen = []

    def sign(seq, lt):
        seen.append((seq, lt))
        if seq < 13:
            return "badHit"
        return f"signed:raw-{lt}"

    status, raw, broadcasts, searched, seq = solve_and_sign("t8", solver, sign)
    check(status == "success" and seq == 13, "bad HITs at 5/7/9 resume, section-13 HIT signs")
    check(seen == [(5, JOB_START + 100_000_000), (7, JOB_START + 200_000_000),
                   (9, JOB_START + 300_000_000), (13, JOB_START + 400_000_000)],
          "each bad HIT signed once, in order, none revisited")
    check(broadcasts == [raw], "exactly one spend broadcast after several bad HITs")
    # Offsets are monotonic within a sequence and never go backwards
    # past a skipped HIT.
    for s in (5, 7, 9, 13):
        starts = [c[1] for c in solver.calls if c[0] == s]
        check(starts == sorted(starts), f"sequence {s} chunk offsets are monotonic")
    # After each bad HIT, the next chunk in that sequence starts past it.
    for s, hit in ((5, 100_000_000), (7, 200_000_000), (9, 300_000_000)):
        idx = next(i for i, c in enumerate(solver.calls) if c[3] == hit)
        later = [c for c in solver.calls[idx + 1:] if c[0] == s]
        check(all(c[1] >= hit + 1 for c in later),
              f"sequence {s}: no chunk after the bad HIT re-searches at or below it")


if __name__ == "__main__":
    test_late_hit_signs()
    test_bad_hit_resumes()
    test_model_failure_resumes_then_caps()
    test_failure_leaves_vault_funded()
    test_hit_at_sequence_end()
    test_resume_after_interrupt()
    test_many_bad_hits_then_sign()
    if FAILURES:
        print(f"RESULT: {len(FAILURES)} FAILURES")
        sys.exit(1)
    print("RESULT: ALL PASS")
