# Security-audit fix — test results (2026-12-06)

Fixes for the audit Ash ordered ("make sure the wallet is safe secure
and working properly (no major exploits, proper PQSB)"). All host
tests, the PC/web regtest cycle and the testnet cycle were re-run
after the core changes. No mainnet broadcast, no real LTC moved.

## Host tests — all pass

Run 2026-12-06 (after the final server.py change; C/iOS tests
unaffected by it, re-run values identical to the earlier pass):

- `ios/PQSBCore/tests/test_lock pqsb_vector.json` — ALL PASS
  (script bytes, P2WSH address, `script_of_address` round-trip and
  negatives — bech32 vs bech32m, program lengths, short inputs,
  bad checksum, wrong network; `try_tx` 9/9; witness 51/51; job
  bytes + SHA-256 match Python).
- `ios/PQSBCore/tests/test_solver /tmp/wallet_test.job 500000166` —
  ALL PASS (first HIT 500000166; chunked resume finds second HIT
  501000058).
- `ios/PQSBCore/tests/test_wallet pqsb_vector.json` — ALL PASS
  (fresh real-limits lock, legacy-vs-real address separation, fee
  gate refuses 5,000-litoshi templates, bad-HIT skip, sign at
  500000232 → wtxid
  `a07894589332ac335fcd596a72cb78b1da1bce4f4f400182e5ea7ccb739d50a0`,
  wrong locktime refuses).
- `ios/PQSBCore/tests/test_max_sign toy_vector.json` — ALL PASS
  (281 s).
- `ios/tests/test_broadcast_request.py`, `test_max_sign.py`,
  `test_multi_vault_send.py`, `test_send_validation.py`,
  `test_vault_manager.py` — all pass.
- `tests/test_security_fixes.py` — all 34 checks pass (auth 401/200,
  `--host 0.0.0.0` refused, static allowlist, address validation,
  body-size limit, demo store separation, funding scan with mocked
  explorer incl. retire-on-spend and outage-leaves-vault, abort
  cleanup — hex file deleted, vault restored to funded, orphan
  change vault discarded — dust + unconfirmed-funding refusals,
  temp-file mode 0600, destination validated before any vault is
  touched, live `POST /api/refresh`).

## PC/web regtest cycle — ALL REGTEST STEPS PASSED

`tests/regtest_wallet_cycle.py`, run 2026-12-06T17:59:15Z
(`tests/regtest_results.json`), `.venv/bin/python`:

- Exact send: spend
  `3a9438c2c7b80c5d1ffdf209d0bcd19d2dbe33f664aaa8db5822e1d378dc757b`,
  vsize 1060, 51 witness items, 7,292,846,080 tries, 793.1 s,
  confirmed in block
  `99ffa9901ca8e267a0d78769273cdcd629c9da2d5182612ffa05b255a95cfd1e`,
  vault retired.
- Change send: spend
  `e8a59c3f0aa5dee9981104de893fc82900cf467c9aa2b0495264f56798e5d3d1`,
  vsize 1103, 4,095,737,856 tries, 453.4 s, confirmed in block
  `43ba935473e9bab11b0440969ed8045bc82c8978161b291b8b7f40c7a3d0087f`,
  change vault funded on-chain (498,000 litoshis).
- Cancel: job `9d479101-88e3-4b9e-95cb-7bb88832ae9f` cancelled, signed
  hex deleted (file + job), vault restored to `funded`, orphan
  change vault discarded, funding UTXO still unspent on-chain.

Notes on the road here (kept for honesty, not hidden): the first
run's cancel solve drew ~1,790 s and the driver's 1800 s wait
expired 11 s before the solve finished — the job itself completed
correctly server-side (cancelled, hex deleted, vault restored).
The wait was raised to 3600 s. The second run was killed mid-cancel
by a VM/runtime restart. The third run failed only on a bad driver
assertion (`VaultRecord` has no `change_of` field; fixed to check
the job's `change_vault_id`). The fourth run passed cleanly.

## PC/web testnet cycle — TESTNET WALLET CYCLE PASSED

`tests/testnet_wallet_cycle.py`, run 2026-12-06T18:47:54Z
(`tests/testnet_results.json`):

- Funding tx
  `1b3245bd5884be235beb566af851493ef0bc18e14cd41aeee867139693e79734`,
  100,000 litoshis to a fresh level-80 vault, confirmed in block
  5113315 (7 confirmations at check), marked funded via
  `POST /api/refresh` (not a direct store edit).
- PQSB spend
  `4543ab1e8296b7de2fc5d97b3a052674cdfab49e6c4a3554463bf2c5c374fc63`,
  vsize 1103, 51 witness items, 12,637,437,952 tries, 1,377.8 s
  solve (1,432 s wall), broadcast via XChain, 50,000 to the
  funding address + 48,000 change, fee 2,000. Destination UTXO
  confirmed on-chain (XChain); change UTXO confirmed (3 confs at
  check); BlockTailor testnet page shows the txid (11,342 bytes).
  Vault retired, change vault funded, balance 48,000.

Notes: litecoinspace **testnet** was unreachable during this run
(25 s timeouts even via curl, while mainnet answered in 0.5 s), so
the funding scan fell back to XChain `get_utxos` — that fallback
(`explorer_get` in `web/server.py`) is part of this fix, and the
run above proves it live. The first testnet attempt failed on the
outage before the fallback existed and stranded 100,000 testnet
litoshis in a vault whose store was then wiped (testnet coins only,
no real value). A second attempt broadcast fine but crashed the
driver on a missing `VaultStore` import in step 3 (fixed); the
third attempt passed cleanly.

## What changed after the cycles (not re-run end-to-end)

One small server change landed after both cycles: `do_GET` /
`do_POST` now wrap handlers so an unhandled error returns a JSON
500 instead of dropping the connection (found by the security
test: a wrong-password vault store made `/api/receive` hang up).
Verified directly: wrong-password store → `{"error": "internal
error: vault store authentication failed — wrong password or
tampered file"}` HTTP 500, and `/api/status` still answers 200.
It touches only error handling, not the solve / broadcast /
refresh paths, so the cycles were not re-run for it.
