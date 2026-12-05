# PQSB Litecoin Wallet — Detailed plan

## Goal
Litecoin wallet (PC + web, one shared core) where every send is a level-80
PQSB spend. No separate normal-signature send path — every send goes through the
PQSB puzzle, which itself uses ECDSA verification as its introspection mechanism
(see README §1 correction). Do not describe any send as ECDSA-free.

## Proven parameters (do not re-derive; verify at build time)
- Level 80: 9 positions, 79 commitments, 4 pins, 1,985-byte script, 201 ops.
- Spend: ~1,060–1,063 vB, 51 witness items, 2,000-litoshi fee in proven runs.
- Solve: ~442 s mainnet, ~592 s testnet, on the sandbox CPU solver.
  Expect ~7 min; show progress; do not timeout the job early.
- Vaults are one-use. A spent vault is retired forever.
- Mainnet proof txs: funding `7e603d87…b1bd0` block 3224866;
  spend `9c0df888…f76c` block 3224872.

## Architecture
- `core/wallet_core.py` — pure logic, no I/O beyond injected clients:
  `VaultStore` (encrypted vault records), `ExplorerClient` (balance/history
  via litecoinspace API, with a second explorer for confirmation),
  `SendJob` (state machine: draft → solving → built → broadcast → confirmed
  / failed; a job is resumable after UI refresh by job id).
- `core/pqsb_engine.py` — interface only in this skeleton:
  `create_vault(network) -> VaultRecord`, `solve_spend(vault, outpoint,
  amount, destination, fee, progress_cb) -> SpendTx`.
  Real implementation = thin wrapper over the proven port code, gated on
  the approval in README §0. No other module imports the port code directly.
- `web/server.py` — stdlib-only HTTP server, JSON API + static UI.
  Endpoints: `GET /api/balance`, `GET /api/vaults`, `POST /api/receive`,
  `POST /api/send`, `GET /api/jobs/<id>`, `GET /api/history`.
  The server never logs secrets and never returns a lock secret over the API.
- `pc/run_pc.py` — starts the same server bound to 127.0.0.1 and opens the
  system browser. PC and web are the same app; "PC" is the local deployment.

## Receive design (chosen)
Direct-to-vault, fresh vault per receipt (see README §2 for the trade-off).
Rules:
- A vault address is shown only while its vault is unspent and unfunded-or-funded.
- The moment a vault is spent, its address is retired and removed from the
  receive screen. A background watch flags any later payment to a retired
  address as an emergency (funds may be unrecoverable if the lock was already
  used — a second spend from the same lock breaks the forger bound).
- Dust / below-fee receipts: warn before showing the address if the expected
  amount would not cover a 2,000-litoshi PQSB spend fee.

## Send design
- One vault per send in the MVP. Amount + fee must fit in that vault;
  change (vault − amount − fee) goes to a fresh vault, never to the spent
  vault and never to a normal address.
- Fee shown up front; re-check relay rules before broadcast.
- Solve locally. Progress = elapsed time + tries/second when the engine
  reports it. Cancel before broadcast leaves the vault unspent.
- After broadcast, poll explorers until confirmed; only then mark the vault
  spent and the job complete. If broadcast returns a txid, do not build a
  second spend from the same vault even if confirmation is slow.

## Explorer / history
- Primary: litecoinspace.org API. Confirmations cross-checked on a second
  explorer (e.g. Blockchair) before marking a send confirmed in the UI.
- History is derived from on-chain data for the wallet's vault addresses,
  not from a server-side database the user must trust.

## Secrets, backup, recovery
- No seed phrase (PQSB locks are not seed-derivable in the proven code).
- Vault store encrypted at rest under a user password (password-derived key,
  per-vault encryption, mode 600 files). No plaintext `lock.json` in the wallet.
- Backup: encrypted export + password kept separately. Loss of both = funds
  locked forever. Leak of the store + password = anyone can spend.
- The UI must state both facts at creation, at receive, and before send.
- Never log, display, or transmit a lock secret.

## Broadcast
- XChain encoder first (browser User-Agent; plain urllib was Cloudflare-403'd
  on mainnet), litecoinspace push as fallback. Record which route worked per
  transaction. Save the signed spend hex locally (mode 600) before broadcast
  so a failed broadcast can be retried by the user manually.

## Testing (after the §0 approval)
1. Unit: core state machine, fee/change math, address retirement, mock engine.
2. Regtest: fresh chain; receive → PQSB send (exact amount, and with change);
   confirm on local node; verify vault retirement.
3. Testnet: same cycle on public testnet; verify on two explorers; record
   solve times and fees in TEST_RESULTS.md.
4. No mainnet test in this task. Mainnet funding needs a separate explicit
   go-ahead naming amount and address.

## Known limitations / open questions
- PQSB is experimental and unaudited; no Litecoin standalone consensus
  verifier exists in the port.
- Solver is CPU-bound (~7 min at level 80). GPU/Metal solvers exist upstream
  for Bitcoin; porting them to Litecoin is future work, not in the MVP.
- Multi-vault sends, RBF / fee bumping, and handling payments to retired
  vaults are designed, not implemented.
- Hosted multi-user web deployment is out of scope: web = self-hosted
  instance of the same local app. A hosted version would be custodial and
  needs its own security design.
- Open question for Ash: should the wallet also support an inscription
  (commit/reveal) receive path like the zk_shark original, or stay
  direct-to-vault only? Default: direct-to-vault only (the proof is the spend).

## iOS — all-local rework (2026-12-05)
- Native SwiftUI app, no server: `ios/PQSBWallet/` (Models, WalletCore,
  ExplorerAPI, SolveEngine, ContentView) + C core `ios/PQSBCore/` (hash,
  u256/secp256k1, lock, wallet API, in-process solver wrapper over the
  vendored `solver/search.cu`, ARM-SHA CPU build).
- Vault store on iOS is PBKDF2-HMAC-SHA256 (600,000 iterations) +
  AES-GCM (CryptoKit), store-level salt so Face ID unlock works via a
  Keychain-held derived key; password is the fallback and is never stored.
- Network on iOS is only public explorer APIs (litecoinspace.org,
  XChain encoder for broadcast). PWA/web + PC versions are unchanged.
- C core host-verified (see TEST_RESULTS.md); Swift not compiled in the
  sandbox — GitHub Actions build is the verification step.
- Known next steps: BGProcessingTask for background solving; password
  change / vault export; on-device solve-time measurement.
