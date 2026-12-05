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
