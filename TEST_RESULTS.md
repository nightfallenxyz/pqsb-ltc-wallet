# Wallet build log — TEST RESULTS

## Status: TESTED on regtest + testnet (2026-12-05)

Both cycles were run with the real engine after Ash's go-ahead
(2026-12-05 13:04 EST, and "ok make the wallet" after the OP_CHECKSIG
investigation). No mainnet transaction was broadcast by this wallet;
no real LTC moved.

## Regtest — ALL STEPS PASSED (2026-12-05, started 18:46:52 UTC)
Driver: `tests/regtest_wallet_cycle.py` (fresh regtest node, wallet
server on 127.0.0.1:8765, test password only). Full log: /tmp/regtest-cycle.log;
machine results: `tests/regtest_results.json`.

- Exact send: vault funded 1,000,000 litoshis (funding tx
  b8a38cf32c9ce2950a01d0401566caea8b2fafa3b6b0183f43c62cfb723d6520:0),
  PQSB spend 16b34e03a428dd94a100210871115fec9b9959b8a3de12104580ed9ff62b4e3e,
  998,000 litoshis, fee 2,000, vsize 1,060, 51 witness items,
  7,469,006,848 tries in 806 s (wall 811 s), testmempoolaccept allowed,
  mined 1 confirmation (block 5be8cbb2817fb8fbe5dba96ab5ec33c663f7c34191c616c172b8bccb9ed93896),
  vault retired (address no longer a receive address).
- Change send: vault funded 1,000,000, send 500,000, change 498,000 to a
  fresh vault rltc1qkqgaejvxhvex4h2r4gzvuwk0wdh49ycawngjmym2f67rgay5sn0qj562he,
  spend c47b5075a561be0e162d3a4ae882e8980ea51b35f1aeabc2b7fb66963f289b86,
  vsize 1,103, 3,293,577,216 tries in 358 s (wall 361 s),
  testmempoolaccept allowed, mined 1 confirmation, change output verified
  on-chain (output 1 = 498,000 to the change vault), change vault marked
  funded, balance 498,000 litoshis.
- Cancel: send started then cancelled immediately; job ended "cancelled",
  the solve still ran to completion (solver cannot be interrupted mid-run)
  but nothing was broadcast (txid not in mempool), funding UTXO still
  unspent on-chain, vault still unspent.
- The BIP143 sighash-amount bug found in the paused run (payout amount
  passed where the input/vault amount belongs) was fixed before these
  runs and did not recur: both spends were accepted by testmempoolaccept
  and mined.

## Testnet — PASSED (2026-12-05, started 19:09:37 UTC)
Driver: `tests/testnet_wallet_cycle.py`, funded from the throwaway
testnet key tltc1qme3c2xjt0pr5spz2wx88d948mhtra5rpsz69pt (UTXO
c0a4769c…:1, 989,630 litoshis). Full log: /tmp/testnet-cycle.log;
machine results: `tests/testnet_results.json`.

- Vault funding: f3c926518e53289c1e3d036746a2e7481eff39c88a2b37539789a97b44b88cb1,
  100,000 litoshis to fresh vault
  tltc1qyd9lks60ap6e2ygh2azvdlhm33sgdxadastd9km5dk40zvp4ysgsh2k7sw,
  fee 370, vsize 153, confirmed block 5108917 (1 confirmation at check).
- PQSB spend (with change): c1bf217681d30ff5a653db89a6c0e89bcb0ce36c363a37c37ad1b4ef90b0519f,
  50,000 litoshis to the funding address + 48,000 change to a fresh vault,
  fee 2,000, vsize 1,103, 51 witness items,
  6,382,682,112 tries in 687 s (wall 711 s), broadcast via XChain
  encoder (TLTC), confirmed in block 5108934.
- Verification (two explorers, independent re-check after the run):
  XChain get_utxos shows the spend's vout 0 = 50,000 to the funding
  address and vout 1 = 48,000 to the change vault, both in block 5108934,
  2 confirmations at re-check; BlockTailor testnet tx page shows the same
  txid, block 5108934, fee 2,000, vsize 1,103, 51 witness items, input
  v0_p2wsh from the funding tx.
  NOTE: `testnet_results.json`'s `destination_utxo` field captured the
  funding tx's own change UTXO (889,260, tx f3c92651…:1), not the spend
  output — the spend output was verified separately as above.
- Spent vault retired; change vault marked funded; wallet balance
  48,000 testnet litoshis at end of the cycle.
- Testnet vault data was wiped from `wallet/data/` after the cycle
  (testnet-only secrets, test password).

## Proven reference numbers (mainnet test, 2026-12-05 — not wallet tests)
- Funding 7e603d87…b1bd0, 0.1 LTC, block 3224866
- Spend 9c0df888…f76c, 0.09998 LTC, fee 2,000, vsize 1,063, 51 witness items,
  solved in 442 s, block 3224872

## Solve-time note
Level-80 solves on this sandbox CPU varied widely: 358 s, 687 s, 806 s.
Mean is ~7 min, but a single send can take 13+ min. The UI must show
progress and never promise ~7 min as a bound.

## iOS all-local rework — C core host verification (2026-12-05)

Location: `ios/PQSBCore/` (C core + vendored solver) and `ios/PQSBWallet/`
(native SwiftUI app, no server). Swift was NOT compiled here (no
swiftc/clang on the host); the GitHub Actions build is the verification
step for the Swift/Xcode side.

Test vector: `/tmp/pqsb_vector.json` — deterministic level-80 test lock
from `PinLock.level(80, test=True)` (limits all 59, n=79, h=9, k=4,
script 1,985 bytes, testnet address
`tltc1qu03p65lw3m0yqtxpgsvqmzeqqt62ya076j8gjk34j8ur5dpgpj5sjjz0qq`).
Solution `[(25,1),(73,-1),(45,-1),(21,-1),(70,-1),(39,-1),(63,-1),(18,-1),(56,1)]`
found by Python in 125 tries, locktime 500000124, sequence 2147483649.
Quirk: the vector's solution/witness/txid/job were generated with amount
**50,000** (Python `try_tx(50000)` returns exactly the stored solution;
`try_tx(47000)` returns None); the `tx_hex` output of 45,000 is a dummy
carrier. The vector's `"txid"` is the **unsigned** tx's txid
(`8b8b18e660ca5adcaf50e448653c54ad8544a2a72d742e2e99e3bdb2908192f2`); the
spend's wtxid is `0694b795d585948467bee6a426b3f5b7ff8e0df5524dba33a71fb660d9e1d59c`.

### test_lock.c — ALL PASS (host, g++ -O2, 4 cores, SHA-NI)
- Script bytes match Python; P2WSH address matches; script_of_address
  round-trips.
- try_tx finds the known solution (9/9 pairs); witness 51/51 bytes match
  Python exactly; C model accepts the witness ("accepted"); relay rules hold.
- Unsigned txid matches; spend wtxid matches; job bytes (10,350) + SHA-256
  match Python (`41a1a2a6836739ec17b3fae20974481c1767dfe401b6ad06e6989a2db4a04854`).
- All 10 BIP143 digests verified individually against Python (dig[0] =
  `dbfa8a54a53bbf4b92def187b72adf22ba03c4d0e6facbbd3df30a643900112a`, etc.).
- The C-generated job feeds the proven `search_shani_cpu` binary, which
  finds `HIT b=500000124`, searched 1.0M at 0.51 M/s, DONE in 2.07 s.

### test_solver.cpp (in-process wrapper) — ALL PASS
- Job validates; full run HIT b=500000124 in 2.82 s (1,048,576 tries).
- Chunk1 with `--limit 1000000` finds the HIT; chunk2 resuming with
  `--from 1000000` finds a **second** HIT at 501000285 — the puzzle can
  have several valid locktimes, so resume-past-a-hit finds another one;
  this is correct behavior, not a bug.

### test_wallet.c (Swift-facing API + solver) — ALL PASS
- Lock address from secret blob matches the vector; fresh lock generates
  (example fresh testnet vault
  `tltc1qpdlxuvtvf9krcagwsrydm7rnyvvmndnwym9kfjvul8k5wq5qrekquvl4tc`)
  and round-trips from its secret.
- Job builds (10,350 bytes) and validates; solver finds locktime 500000124;
  sign_spend succeeds (model-checked), raw tx 3,997 bytes, wtxid matches
  Python; wrong locktime 500000125 refuses to sign (returns -2).

### Bugs found and fixed by this verification
- `(N+1)/2` constant had a garbled low limb `0xDFFD5E8CD0364141`; correct
  limbs (little-endian) are `0xDFE92F46681B20A1, 0x5D576E7357A4501D,
  0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF`. The `(N-1)/2` halves in
  `pqsb_lock.c` and `pqsb_u256.c` end in `…B20A0`, not `…B20A1`.
  `PQSB_N` limbs verified correct.
- RIPEMD-160 `R2` (r') table had only 79 entries — the missing value 14
  belongs at index 75 (row 4:
  `12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11`), not at the end; verified
  against Pieter Wuille's secp256k1 `tools/ripemd160.py`. After the fix,
  RIPEMD-160 matches Python `hashlib` for all 131 tested input lengths
  (0–130) and the standard vectors (empty
  `9c1185a5c5e9fc54612808977ee8f548b2258d31`, "abc"
  `8eb208f7e05d987a9b044a8e98c6b087f15a0bfc`). The earlier session's
  RIPEMD-160("abc") "verification" of `91143734…` was wrong.
- `u256_sub` was not alias-safe (first loop overwrote `b` before the
  redo loop read it, so `P-2` computed as `2`); fixed to a single
  alias-safe implementation. RFC 6979 second round used the stale `v`
  in the message; fixed. After fixes: 1G =
  `0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798`,
  2G = `02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5`
  (matches Python), sign(1, 12345) DER byte-identical to Python, verify
  = 1, parse_der = 1, lift_x of G's x = 1, on-curve = 1.
- `pqsb_witness` wrote items into `uint8_t items[64][128]` and overflowed
  on the 1,985-byte script item (buffer-overflow abort in the test run);
  rewritten to write straight into the output buffer.
- `pqsb_tx_serialize` witness handling fixed (non-witness only; witness
  serialization is `pqsb_tx_serialize_wit`); dead `assign_rec` removed;
  `position_candidates` `nd` when d==0; arrangements memo moved from
  stack to heap (4096 entries, `calloc`); digest-block midstate/comp
  are little-endian (`<8I`); `_compress` uses the no-feed-forward
  variant; OP_ROLL in the model does an element-wise shift of both stack
  buffers and lengths.

### iPhone solve-time estimate (NOT measured)
Desktop CPU took 358–806 s for a level-80 spend. An iPhone (6 cores,
NEON + ARM SHA) is estimated at 8–20M tries/s, so ~6.4B tries is roughly
5–13 min best case, 20–40 min if throttled/backgrounded. No on-device
measurement exists yet; the UI shows progress and never promises ~7 min.

### GitHub Actions build of the all-local iOS app (2026-12-05)
- Run 47567857020 (push 813c69e, "Build unsigned IPA"): **success**,
  1m29s. Artifact `PQSBWallet-unsigned-ipa` downloaded to
  `ios/PQSBWallet-unsigned.ipa` (274 KB; Mach-O 64-bit arm64,
  bundle id `com.pqsb.litecoin.wallet`). This is the first successful
  compile of the Swift code anywhere.
- Three earlier runs failed at the archive step and were fixed:
  run 47567266239 — PBKDF2 salt was on `Vault`, not `WalletStore`
  (7 errors); run 47567369346 — Swift exclusivity, `job.count` /
  `raw.count` read inside `withUnsafeMutableBytes` (2 errors);
  run 47567486112 — `Group` in SendView fell back to the Table
  overload, "generic parameter 'R' could not be inferred" (the
  optional-selection Picker; replaced with a Menu); run 47567717832 —
  `ProcessInfo.isLowPowerMode` does not exist (it is
  `isLowPowerModeEnabled`).
- Still not tested: the app has never run on a real iPhone; no
  on-device solve, no sideload install test.
