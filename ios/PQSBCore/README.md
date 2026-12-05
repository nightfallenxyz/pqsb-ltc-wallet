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

Test vector: `/tmp/pqsb_vector.json` — deterministic level-80 test lock from
`PinLock.level(80, test=True)` (limits all 59, n=79, h=9, k=4, script 1,985
bytes, testnet address
`tltc1qu03p65lw3m0yqtxpgsvqmzeqqt62ya076j8gjk34j8ur5dpgpj5sjjz0qq`).
Quirk: the vector's solution, witness, txid and job were generated with
amount **50,000** (Python `try_tx(50000)` returns exactly the stored
solution; `try_tx(47000)` returns None); the `tx_hex` output of 45,000 is
a dummy carrier. The vector's `"txid"` is the **unsigned** tx's txid
(`8b8b18e660ca5adcaf50e448653c54ad8544a2a72d742e2e99e3bdb2908192f2`); the
spend's wtxid is `0694b795d585948467bee6a426b3f5b7ff8e0df5524dba33a71fb660d9e1d59c`.

Results (2026-12-05, all pass — see `../TEST_RESULTS.md` for the full log):
- `test_lock`: script bytes, P2WSH address, `script_of_address`
  round-trip, `try_tx` finds the known solution (9/9 pairs), witness
  bytes match Python exactly (51/51), C model accepts the witness, relay
  rules hold, unsigned txid and spend wtxid match Python, job bytes
  (10,350) and job SHA-256 match Python.
- `test_solver`: in-process run finds `HIT b=500000124`; chunked
  `--limit`/`--from` resume works (a resume past a hit finds a second
  valid locktime — the puzzle can have several, that is correct).
- `test_wallet`: fresh lock generates and round-trips from its secret,
  job builds and validates, solver finds the known locktime, sign
  succeeds (model-checked) with wtxid matching Python; a wrong locktime
  refuses to sign.

Two real bugs were found and fixed by this verification: a garbled
`(N+1)/2` constant (`0xDFFD5E8CD0364141` → `0xDFE92F46681B20A1`) and a
RIPEMD-160 `R2` table missing its last entry (14 belongs at index 75,
not appended at the end). The earlier session's RIPEMD-160("abc")
"verification" was wrong — the true test vector is
`8eb208f7e05d987a9b044a8e98c6b087f15a0bfc`.
