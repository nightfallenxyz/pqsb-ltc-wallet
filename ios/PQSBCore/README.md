# PQSBCore — C core for the all-local iOS app

Pure C/C++ reimplementation of the pieces the wallet needs from the Python
port (`pqsb-ltc-port/implementation-app/qsb2/`), so the iPhone can generate
vaults, build jobs, solve, and sign spends with no server. No Python, no
network in this layer.

| File | What it is | Ported from |
|---|---|---|
| `pqsb_hash.c/.h` | SHA-256, SHA-256d, RIPEMD-160, HASH160, HMAC-SHA-256, PBKDF2-HMAC-SHA-256, SHA-256 midstate / partial compression (incl. the no-feed-forward variant the job builder needs) | `qsb2/solver.py`, Python `hashlib` |
| `pqsb_u256.c/.h` | 256-bit arithmetic + secp256k1: Jacobian mul, compress/decompress/lift_x, verify, RFC 6979 sign, DER | `qsb2/ecc.py` |
| `pqsb_lock.c/.h` | Lock generation, script building with pins/tags, digests, matches/try_tx/assign, witness, job builder, model check, relay rules, wipe | `qsb2/p2wsh.py`, `p2wsh_pins.py`, `predicate.py`, `tx.py` (BIP 143 + addresses), `solver.py` (mode-4 job), `model.py` |
| `pqsb_wallet.c/.h` | Thin Swift-facing API: secret blob (2,560 bytes = 79 scalars + key, 32-byte big-endian each), new lock, address, build job, sign spend | — |
| `pqsb_solver.cpp/.h` | In-process wrapper for the vendored solver | — |
| `solver/` | Vendored, unmodified solver sources (`search.cu`, `shared.h`, `host_shim.h`, `cpu_wide.h`, `sha256_armv8.h`, `sha256_x86.h`) | `implementation-app/solver/` |

## Vendored solver provenance

The `solver/` files are byte-identical copies of the Litecoin PQSB
port's solver (`~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app/solver/`,
itself ported from Espresso Systems' PQSB `search.cu`). No upstream
commit is recorded in the port tree, so the pin here is the file
hashes, verified 2026-12-06 (SHA-256, wallet copy == port copy):

| File | SHA-256 |
|---|---|
| `search.cu` | `0e63ab0cce76ef407f3283858cf2634a1c7ac1aec6ef03a44586cf8d28d148e5` |
| `shared.h` | `e5bd23d17600905d8d6789a349eedc9c7d53fec4a1747a2979d91a7fa3c15f58` |
| `host_shim.h` | `25003c6b953c2edb9436013f897cc177f44b2a062c4cf5809e0dc5ea207e57ad` |
| `cpu_wide.h` | `4772f1e453c0bd12ab1a151a25926e84accf251dcc2663631048643e4aa9e37c` |
| `sha256_armv8.h` | `1ecfb06f2441406166cdd228414329e071eefc1a4c020b03c570e5a326a3ac4d` |
| `sha256_x86.h` | `98a1691d392242a00598866425921973e2f25745b36e9c32386a1493eb6f8b57` |

If any of these change, re-verify the solver against the Python port
(`qsb2/solver.py` mode-4 jobs) before shipping. The wrapper
(`pqsb_solver.cpp`) is ours, not vendored: it renames the solver's
`main()` and validates jobs with `pqsb_job_validate()` first, because
the vendored solver calls `exit()` on a malformed job.

## Limits: real level 80 vs legacy all-59 vaults

New vaults use the real level-80 limits `{56,59,59,59,59,59,59,59,59}`
(`PQSB_LIMITS80_REAL`). Every iOS vault made before 2026-12-06 was
built with the all-59 TEST limits by mistake, so its forgery bound is
~2^-56 (owner tries ~221) instead of ~2^-80 (~3.7B tries) — that is
also why the December iPhone solve took ~10 s. Those vaults are still
spendable, but ONLY under the legacy limits (`PQSB_LIMITS80_LEGACY`):
the limits are stored per vault (`Vault.limits`, nil = legacy) and the
Swift layer calls the `*_limits()` C variants with them. The plain C
functions default to the real limits. A legacy vault re-derived with
the real limits is a different address — never do that. See
`pqsb_wallet.h` and `SECURITY_AUDIT_FIXES.md` at the wallet root.

A solve at real level 80 takes minutes (desktop: 162–806 s), not
seconds, and one sequence (2^29 locktimes) is exhausted ~86% of the
time, so the app advances through sequence numbers (up to 64) until
a HIT signs. Every spend costs exactly 2,000 litoshis — the C wallet
API refuses any other fee.

## Solver wrapper

`pqsb_solver.cpp` renames the solver's `main()` to `pqsb_solver_main()` via
`#define main pqsb_solver_main` + `#include "solver/search.cu"` with
`QSB_HOST_BUILD` and `QSB_ARM_SHA`, then calls it in-process with job files
in the app sandbox and parses `HIT`/`DONE` lines from a temp output file.
`QSB_ARM_SHA` is enabled only when the compiler reports
`__ARM_FEATURE_CRYPTO` (every iPhone that runs iOS 16 has ARMv8 SHA2);
otherwise it falls back to the plain CPU build.

**Safety note — read this before touching the solver.** The vendored solver
calls `exit(2)`/`exit(3)` on a malformed job (`die()`/`check()`). That would
kill the app. The wrapper therefore validates every job first with
`pqsb_job_validate()` (magic `QSBJOB3\0`, version/mode fields, h/n/count
bounds, flags, 200 zero bytes) and the app only ever passes jobs built by
its own `pqsb_job()`. Never feed it an untrusted job file.

## Host tests (Linux, gcc/g++, `-O2`)

```
cd PQSBCore/tests
gcc -O2 -I.. -o test_lock test_lock.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c
g++ -O2 -I.. -o test_solver test_solver.cpp ../pqsb_solver.cpp ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c
gcc -O2 -I.. -o test_wallet test_wallet.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c ../pqsb_wallet.c ../pqsb_solver.cpp -lstdc++
./test_lock && ./test_solver && ./test_wallet
```

Test vector: `tests/pqsb_vector.json` (committed here, so the tests do
not depend on `/tmp`) — deterministic level-80 test lock from
`PinLock.level(80, test=True)` (limits all 59, n=79, h=9, k=4, script 1,985
bytes, testnet address
`tltc1q9aef4wu7vcnrcczc70plfe2uzj5g2xlg8pmwmlqtm7y26sgjw6wsugwfdq`).
Quirk: the vector's solution, witness, txid and job were generated with
amount **50,000** (Python `try_tx(50000)` returns exactly the stored
solution; `try_tx(47000)` returns None); the `tx_hex` output of 45,000 is
a dummy carrier. The vector's `"txid"` is the **unsigned** tx's txid
(`1d1d28be17c461cb0a88b003e50ca08bba035776dafa999932a3841af226f8fb`); the
spend's wtxid is `c6009ec669c436b528f2309b0cc806079050747d4868c33b47bb7117bb028861`.
Because the vector is a TEST-limits lock, `test_wallet.c` uses the
`*_limits()` wallet API with the legacy all-59 limits, and its spend
template is fee-2000 (50,000 in, 48,000 out): signing at locktime
500000232 gives wtxid
`a07894589332ac335fcd596a72cb78b1da1bce4f4f400182e5ea7ccb739d50a0`
(Python reference, model-accepted).

Results (2026-12-06, all pass — see `SECURITY_FIX_TEST_RESULTS.md` at
the wallet root for the full log):
- `test_lock`: script bytes, P2WSH address, `script_of_address`
  round-trip, `try_tx` finds the known solution (9/9 pairs), witness
  bytes match Python exactly (51/51), C model accepts the witness, relay
  rules hold, unsigned txid and spend wtxid match Python, job bytes
  (10,350) and job SHA-256 match Python. Plus `script_of_address`
  negatives: v1/bech32m vs v0/bech32 checksum types, program lengths,
  short inputs (the old n5-7 underflow), bad checksum, wrong network.
- `test_solver`: in-process run finds `HIT b=500000166` on the
  fee-2000 job; chunked `--limit`/`--from` resume works (a resume past
  a hit finds a second valid locktime — the puzzle can have several,
  that is correct).
- `test_wallet`: fresh lock generates (real limits — its script matches
  a real-limits rebuild, not a legacy one) and round-trips from its
  secret, legacy-vs-real address separation for one secret, job builds
  and validates, the fee gate refuses a 5,000-litoshi template at build
  and at sign, the solver loop skips a bad HIT (500000166) and signs at
  500000232 with wtxid matching Python; a wrong locktime refuses to sign.

Two real bugs were found and fixed by this verification: a garbled
`(N+1)/2` constant (`0xDFFD5E8CD0364141` → `0xDFE92F46681B20A1`) and a
RIPEMD-160 `R2` table missing its last entry (14 belongs at index 75,
not appended at the end). The earlier session's RIPEMD-160("abc")
"verification" was wrong — the true test vector is
`8eb208f7e05d987a9b044a8e98c6b087f15a0bfc`.
