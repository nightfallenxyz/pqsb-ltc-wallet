# PQSB Litecoin Wallet — iOS (all local)

**Quantum-resistant, PQSB level 80 — not uncrackable, not quantum-proof, not ECDSA-free.**
Experimental, unaudited — do not trust it with coins you cannot afford to lose.
Loss of your password locks your funds forever. There is no seed
phrase and no password recovery.

The PQSB spend uses ECDSA verification as its puzzle-checking (introspection)
mechanism — it is not ECDSA-free. Every send is a level-80 PQSB spend, solved
on this phone (1,060–1,103 vB, fee 2,000 litoshis, one-use vaults). No mainnet
transaction, no real LTC — regtest/testnet only unless Ash separately approves
mainnet.

## All local — no server

This version of the iOS app has **no server dependence**. The old version was
a WKWebView client to the Python wallet server on a PC; that client
(`WalletWebView.swift`, `ServerSettings.swift`) is deleted. What runs where:

| Job | Where it runs |
|---|---|
| Vault generation (fresh level-80 lock per receipt) | On the phone, C core (`PQSBCore/pqsb_lock.c`) |
| PQSB puzzle solving (~4B tries average) | On the phone, vendored C solver (`PQSBCore/solver/search.cu`, ARM-SHA CPU build) |
| Vault secrets at rest | On the phone, AES-GCM encrypted (CryptoKit), key from PBKDF2-HMAC-SHA256, 600,000 iterations; optional Face ID unlock via the Keychain |
| Balance / history | Public Litecoin explorer API only: litecoinspace.org |
| Broadcast | Public API only: XChain encoder (`encoder.xchain.io`), the route that proved reliable for the mainnet and testnet PQSB spends; litecoinspace push as fallback |

## Change-vault persistence fix + FaceID fix (2026-12-06)

Two bugs fixed in this build:

- **Lost change vault (real loss, 44,985,470 litoshis).** A send on
  Dec 6 (spend c7a93c1d…, block 3225436) paid 5,000,000 to its
  destination and 44,985,470 of change to a fresh vault at
  ltc1qdyr…. The broadcast call threw, the app's one-shot outspend
  check missed the just-broadcast transaction, and the old cleanup
  deleted the change vault — secret and all — while the tx was
  actually out. The coins are still on-chain, unspent, but the
  secret was never saved anywhere else, there is no seed phrase,
  and the Keychain holds only the password-derived key, so the app
  cannot recover them. The fix: the change vault's pending txid is
  recorded before broadcast, a pending vault is never discarded,
  the outspend check is retried, and every refresh reconciles
  pending vaults against their spend tx (matched by address) and
  flags any P2WSH output of the wallet's own spends that no vault
  claims. That last check runs on every refresh and would have
  flagged ltc1qdyr… on the next launch.
- **Face ID login.** The lock screen called the biometric Keychain
  check inline in its view body, so every keystroke in the password
  field prompted Face ID, and the stray prompts broke the real
  unlock attempt. The check is now cached once on the model and
  refreshed only when the lock screen appears, and the Keychain
  query itself never prompts.

## Unlock failure fix — "Wallet store is unreadable" (2026-12-06)

After installing the build above, the lock screen refused to unlock at
all: "Wallet store is unreadable. It may be corrupt — do not delete it;
back it up first." The schema audit found this was NOT a schema
mismatch: every field the previous fix added is optional or defaulted,
no required field was added, no type changed, and Swift's synthesized
Codable ignores unknown keys — so a store written by any earlier build
decodes under the current structs (proven in
ios/tests/test_store_decode_recovery.py). The file itself must have been
corrupt / truncated / unreadable, and the old code swallowed the exact
error with `try?`, so there was nothing to diagnose. The fix does not
depend on the cause: unlock now backs the raw store file up first
(`pqsb-wallet-store.json.bak` + a timestamped copy), decodes strictly,
then salvages vault-by-vault (a bad vault is skipped, the rest unlock),
surfaces the exact decode error on the lock screen, and offers a
one-tap "Back up / export store file" action. Nothing ever overwrites
a store file it could not decode: if vaults were skipped in salvage,
the file is left exactly as it is until it is exported for repair.

## Clean main-wallet redesign + multi-vault sends (2026-12-06)

The app is now a normal, mainable Litecoin wallet first, with the
PQSB quantum proofing underneath — not a dev debug screen.

- **Home:** one big balance (LTC, plus a USD equivalent from
  CoinGecko's public price endpoint when it can be fetched — the
  wallet never invents a price, it just shows LTC only when the
  price is unavailable), one Send and one Receive button, recent
  activity, and a small "Quantum-resistant • PQSB level 80" badge.
  No vault jargon on Home.
- **Vaults are hidden:** all vault detail (per-vault addresses,
  funding/spend txids, status, retirement) lives in Settings >
  Advanced > Vaults. They are still auto-managed in the background.
- **Send:** amount entry, destination, a **MAX** button (fills the
  largest sendable amount: total balance minus one 2,000-litoshi
  fee per vault used), the fee and vault count shown live, and a
  confirmation sheet (amount, destination, fee, vaults used, and
  the per-vault split) before anything is solved.
- **Multi-vault sends.** If the amount exceeds the largest single
  vault, the send now works by spending several vaults — each vault
  is its own level-80 PQSB transaction (one input, one solve, one
  broadcast, one 2,000-litoshi fee). `MultiVaultPlanner` in
  WalletCore.swift picks the fewest vaults (largest-first) and
  refuses dust change / dust destination portions instead of
  building them. The exact Dec 5 failure (6,000,000 against vaults
  of 5,010,000 + 1,072,000) now plans as 5,008,000 + 992,000 with
  78,000 change — never as an invalid single-vault tx.
  **Failure semantics:** each vault's transaction is independent.
  If one vault's solve or broadcast fails after earlier vaults
  already went out, those stay sent — they are NOT rolled back.
  The UI reports per-vault status (which txids went out, which
  vault failed and why) and the total actually sent, and the
  failed vault stays funded and retryable. A vault is retired
  only after its own spend broadcasts.
- **History:** clean transaction list — sends and receives, with
  direction, amount, and an explorer link per transaction.
- Solve time: on Ash's iPhone a full level-80 solve took about
  10 seconds — but one solve can be a lucky low-try draw, so the
  app never promises ~10 s; the UI shows tries and elapsed time.
- `ios/tests/test_multi_vault_send.py` mirrors the planner
  (all checks pass here); the GitHub Actions build is the iOS
  compile check. No on-device test of the new UI or of a
  multi-vault send yet. The PC/web wallet was not changed in
  this redesign — it still has the single-vault send and the old
  debug-style UI.

## MAX-send sign bug fixed (2026-12-06)

Ash hit this using MAX: "Vault 1 of 4 failed: A solution was found,
but signing it failed. Nothing was broadcast; the vault is still
funded." Root cause: **a solver HIT is not a signable solution.**
The solver (kernel_pool) only proves that every position has a
candidate opening and a distinct placement exists. It does NOT prove
the pins can be met (picks_for) nor that the arrangements left to a
forger are within the cutoff — pqsb_try_tx() enforces both, so
signing can return -2 at a locktime the solver just reported as a
HIT. The Python port's own search() (qsb2/solver.py) handles exactly
this: it checks every HIT with try_tx + items_ok and SKIPS the ones
that do not pass, continuing the search. The app did not — the first
HIT was final. Change = 0 was ruled out as the cause: test_wallet.c
already signs a no-change level-80 spend, and the MAX allocations
satisfy dest + change + fee == funding.

Measured: Python sampling of random solutions (n=79,h=9,k=4, 4000
runs) puts ~4.75% over the arrangements cutoff alone (3810 at 120,
the rest at 240+), plus picks failures — roughly 1 in 20 solves fails
on its first HIT, and a 4-vault MAX send has ~18% chance of hitting
it on at least one vault. The C host test
(PQSBCore/tests/test_max_sign.c, toy lock h=5,k=2 where HITs are
frequent) measured a 10% bad-HIT rate (2 of 20 HITs on both a
MAX-like change-0 spend and a normal spend with change) and that
resuming just past a bad HIT reaches a good HIT and signs.

Fix: `SignOutcome` in SolveEngine.swift. Signing now returns the C
return code (PQSBC.signSpendDetailed): 0 = signed, -2 = HIT did not
pass try_tx → skip it and resume the search just past that locktime
(capped at 10 skipped HITs, then the send fails with the vault still
funded), -3 = witness failed the C model → terminal, never resumed
past (that would be a real bug). The solving screen says a solution
that does not pass verification is skipped automatically. The
multi-vault failure reporting is unchanged: if a later vault fails
after earlier ones broadcast, those stay sent and are listed with
their txids, and the failed vault stays funded and retryable.

## Broadcast bug fixed (2026-12-05)

The first all-local build signed a spend on Ash's real iPhone but failed
to broadcast it: the encoder answered "Missing required parameter:
tx_hex". Cause: `ExplorerAPI.broadcast` sent the JSON-RPC params as a
positional array (`"params": [rawHex]`); the encoder requires the named
object form `"params": {"tx_hex": "<raw hex>"}` — the exact call the
PC/web wallet and the proven mainnet/testnet runs use. A second latent
bug was fixed at the same time: the response decoder expected `result`
to be a bare string, but the encoder returns `result` as
`{"txid": "..."}` (and the mainnet run log recorded a bare top-level
`{"txid": "..."}`), so a successful broadcast would have failed to
decode. Broadcast now tries XChain first, then litecoinspace push, and
surfaces both failures honestly. `ios/tests/test_broadcast_request.py`
checks the exact request body and all response shapes without
broadcasting anything. Ash's vault from the failed send was still
funded — nothing was broadcast, and the fix is for him to retry in the
app.

No private wallet server, no account, no custodial backend. The phone talks
to the public internet only for explorer reads and broadcast — the same two
public APIs the proven mainnet/testnet runs used.

## Send bug fixed (2026-12-05): one vault = one UTXO

A send on Ash's real iPhone was signed but rejected by both broadcast
routes with `bad-txns-in-belowout, value in (0.0501) < value out
(0.0608)`. Root cause, `WalletCore.swift`
`BackgroundVaultManager.refreshVaults`: it set `fundingAmount` to the
**sum of all UTXOs at the address** (`confirmed + unconfirmed`) while
`fundingTxid`/`fundingVout` pointed at only the **first** UTXO. An
address holding two UTXOs (5,010,000 + 1,072,000 litoshis) was recorded
as one vault holding 6,082,000; the spend was built with 6,080,000 of
outputs against the single 5,010,000 input. The guard in Send
(`amount + fee <= fundingAmount`) passed against the inflated total,
so the invalid transaction was built, solved, and signed before the
chain rejected it. Nothing was broadcast; the vault stayed funded.

Fix:
- A vault's `fundingAmount` is now the value of the single UTXO it
  will spend. If an address holds several UTXOs, each extra one
  becomes a sibling vault record (same address and encrypted secret,
  new id, its own funding UTXO), so every UTXO stays spendable on its
  own and no record ever claims more than its one UTXO.
- Send auto-selects the smallest vault that covers amount + fee; if no
  single vault can cover it, it refuses with a clear message instead of
  building an invalid transaction. Multi-vault sends are not
  supported — a PQSB spend has one input.
- Send re-validates the funding UTXO against the explorer right before
  solving, and asserts `amount + change + fee == fundingAmount`
  before building the job.
- A change vault created for a send that fails or is cancelled is
  discarded instead of left behind as a phantom unfunded vault.
- The Balance tab and Send screen now say the total is across vaults
  and that one send can only spend a single vault, and Send shows the
  max sendable amount for the vault being used.
`ios/tests/test_send_validation.py` reproduces the exact failure
(input 5,010,000, outputs 6,080,000) and the new validation rules.

## Auto vault management + one balance (2026-12-05)

Vaults manage themselves in the background; the user sees one balance.

- **One unified balance.** The Balance tab shows a single total across
  every unspent vault — confirmed as the headline, unconfirmed (mempool)
  shown separately underneath and never counted as confirmed. A spend
  still in the mempool (like tx 06b72103… at first check) leaves its
  change in "pending" until a block includes it. The per-vault list is
  still there below, with each vault's status (Funded • confirmed /
  unconfirmed, Unfunded, Spent — retired, change).
- **Background refresh.** `BackgroundVaultManager` (WalletCore.swift)
  re-checks every vault against litecoinspace.org: UTXO status per
  vault, spent detection via `/tx/{txid}/outspend/{vout}` (so a vault
  is retired even if the app was killed mid-send), and change-vault
  tracking — a change vault is just a vault whose funding UTXO is the
  spend's change output, so it is picked up automatically, no user
  action. Runs as a BGAppRefreshTask (15 min), a BGProcessingTask
  (1 h), and on every app foreground; the Balance tab shows the last
  refresh time, because iOS decides when background tasks actually run
  and there is no guaranteed schedule.
- **Read-only, no password needed.** The background refresh only reads
  vault addresses (plaintext in the store) and updates funding/spent
  fields. It never spends, sweeps, or broadcasts, and it never decrypts
  a vault secret — so it can run while the wallet is locked. A send
  only ever happens when Ash taps Send.
- **Fresh address per receive.** The Receive tab always offers a fresh
  level-80 vault (address + on-device QR code). As soon as the offered
  vault is funded, the next one is generated and offered instead — the
  same address is never shown twice, and a spent/retired vault is never
  offered. Older receive addresses stay valid until spent.
- **Funds sent to a retired vault are flagged, not hidden.** If coins
  arrive at a spent vault, the Balance tab shows a red warning with
  the amount. They are not counted in the balance, and the app does
  not re-spend retired vaults — do not send more to that address.

`ios/tests/test_vault_manager.py` checks the rules on the host (31
checks, including the 06b72103… unconfirmed-spend fixture): unified
confirmed/pending split, change-vault tracking, outspend retirement,
retired-incoming flagging, and the fresh-receive rule, plus source
invariants (background identifiers, no broadcast/decrypt in the
background path). It broadcasts nothing and touches no network.

## Architecture: why CPU ARM-SHA, not Metal

The proven solver is `solver/search.cu` (C/CPU) plus `qsb2/solver.py`. Two
options were considered:

1. **Compile the existing C solver as a native iOS library (chosen).** The
   host build (`QSB_HOST_BUILD`) already compiles the same code for a CPU:
   device memory is host memory, a kernel launch is a loop over the same
   kernel on a few threads. The ARM-SHA variant (`search_armsha_cpu`)
   already compiles for aarch64. `PQSBCore/pqsb_solver.cpp` renames the
   solver's `main()` to `pqsb_solver_main()`, includes `search.cu`, and
   runs it in-process on a background thread, redirecting its stdout/stderr
   to files in the app sandbox and parsing its `HIT`/`DONE` lines.
2. **Port the search to Swift / Metal (not chosen).** The Metal path
   (`search.metal`) is Mac Apple-Silicon only per the solver README, its
   host runtime is macOS-specific, and iOS background GPU limits make it
   riskier. Every iPhone that runs iOS 16 (A11+) has ARMv8 SHA2
   instructions, so the ARM-SHA CPU build is the right call. The wrapper
   enables `QSB_ARM_SHA` only when the compiler reports
   `__ARM_FEATURE_CRYPTO`; otherwise it falls back to the plain CPU build.

Solve-time expectations (estimate, not a promise): desktop CPU took
358–806 s for a level-80 spend. An iPhone (6 cores, NEON + ARM SHA) is
estimated at 8–20M tries/s, so ~6.4B tries is roughly 5–13 minutes in the
best case, and 20–40 minutes if it throttles or the app is backgrounded.
The UI shows tries searched and elapsed time, never a countdown to a
promised finish. Solving is CPU-heavy: the phone gets warm and the battery
drains — keep it plugged in. The solver runs in bounded chunks (16M tries
per call) so the user can cancel between chunks; cancelling before
broadcast loses nothing. A killed app can resume a solve from the searched
offset (the job file and offset are persisted).

## Honest limits first

- **There is no Xcode / macOS / Apple Developer account in the sandbox where
  this was built, so this iOS app was NOT compiled, signed, or run on a real
  iPhone here.** The C core and the solver wrapper were verified on the
  Linux host (see "What was verified here"). The Swift code was written
  carefully but not compiled here — no swiftc/clang on the host. The
  GitHub Actions build is the verification step for the iOS project.
- **An unsigned IPA cannot be installed directly on a stock iPhone.** It
  needs re-signing / sideloading — see "Installing the unsigned IPA" below.
- **The vendored solver calls `exit()` on a malformed job file** (its
  `die()`/`check()`). That would terminate the app. The app validates every
  job with `pqsb_job_validate()` before running it and only ever passes
  jobs built by its own C core — never feed it an untrusted job file.
- **No background solving guarantee.** iOS can suspend the app; the solve
  resumes in the foreground from the persisted offset. A
  `BGProcessingTask` for background solving is a known next step, not yet
  implemented.

## Option 1 — Use it today: PWA (Add to Home Screen)

The PC/web wallet still works as before; this is the same `web/` UI, made
mobile-ready. It still needs the PC server — the PWA is unchanged by the
all-local native rework.

1. On your PC, start the wallet server (from `wallet/`):
   ```
   PQSB_WALLET_PASSWORD=<your password> python3 web/server.py --host 0.0.0.0 --port 8765
   ```
   `--host 0.0.0.0` (not the default 127.0.0.1) is needed so the phone on the
   same LAN can reach it. Keep it on your own LAN / VPN only — **never expose
   this port to the public internet.** Whoever can reach the server can use
   the wallet API; the vault secrets live on that server.
2. On your iPhone, in Safari, open `http://<your-PC-LAN-IP>:8765/` —
   e.g. `http://192.168.1.20:8765/`. (127.0.0.1 on the phone means the phone
   itself, not your PC.)
3. Tap Share → **Add to Home Screen**. It installs as a standalone web app
   (full screen, its own icon, safe-area / notch handling, 48px touch
   targets, 16px inputs so Safari does not zoom on focus).
4. Use it exactly like the web wallet: Balance, Receive (fresh PQSB vault
   per receipt), Send (level-80 solve, ~7–13 min, progress bar, cancel
   before broadcast), History.

## Option 2 — Native iOS app (all local)

`ios/PQSBWallet.xcodeproj` — native SwiftUI app. No web view, no server URL.

- `PQSBWalletApp.swift` — app entry point.
- `ContentView.swift` — lock screen, Balance / Receive / Send / History /
  About tabs, send flow with solve progress.
- `Models.swift` — vault / history / network models, LTC formatting.
- `WalletCore.swift` — PBKDF2 + AES-GCM vault store, Keychain/Face ID
  unlock, thin wrappers over the C core.
- `ExplorerAPI.swift` — litecoinspace.org + XChain encoder only.
- `SolveEngine.swift` — chunked in-process solve with progress/cancel.
- `PQSBCore/` — the C core: `pqsb_hash.c` (SHA-256, RIPEMD-160, HMAC,
  PBKDF2), `pqsb_u256.c` (256-bit arithmetic + secp256k1), `pqsb_lock.c`
  (lock generation, script, BIP 143, predicate, try/assign, witness, job,
  model), `pqsb_wallet.c` (thin API for Swift), `pqsb_solver.cpp`
  (in-process solver wrapper), `solver/` (vendored `search.cu` +
  headers, unmodified except as noted in `PQSBCore/README.md`).
- `Info.plist` — iOS 16+ deployment target, bundle id
  `com.pqsb.litecoin.wallet` (change this to your own id before signing),
  Face ID usage description. No local-networking exception any more: the
  app only talks to public https APIs.

### Build it in Xcode on a Mac

1. Copy this `wallet/` folder to a Mac with Xcode 16+ installed.
2. Open `ios/PQSBWallet.xcodeproj` in Xcode.
3. Select the `PQSBWallet` scheme and a real iPhone as the run destination.
4. Signing & Capabilities: pick your Team. A **free Apple ID** works for
   running on your own iPhone (personal team, 7-day provisioning, a
   limited number of apps — re-sign weekly). A **paid Apple Developer
   account ($99/year)** is needed for TestFlight / App Store, or for
   longer-lived signing.
5. Product → Run (⌘R). On first run, trust the developer certificate on
   the iPhone: Settings → General → VPN & Device Management → trust it.
6. In the app, create a wallet with a password (testnet is the default).
   Receive into a fresh vault, then send. The first send solves on the
   phone — keep it plugged in.

## Option 3 — Unsigned IPA from GitHub Actions (no Mac needed to build)

Workflow: `.github/workflows/build-unsigned-ipa.yml` — **in this repo,
`wallet/` is the repo root**, so the workflow lives at
`wallet/.github/workflows/build-unsigned-ipa.yml`.

If the whole `pqsb-ltc/` folder is the repo root instead, move the file to
`pqsb-ltc/.github/workflows/build-unsigned-ipa.yml` and change
`PROJECT_PATH` in the workflow from `ios/PQSBWallet.xcodeproj` to
`wallet/ios/PQSBWallet.xcodeproj`. The workflow will not find the project
otherwise.

What the workflow does (macOS runner, Xcode):
1. `xcodebuild -list -project ios/PQSBWallet.xcodeproj` — fails early if
   the project / scheme name is wrong.
2. `xcodebuild archive … -destination "generic/platform=iOS" CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY=""`
3. Packages the `.app` from the archive as `Payload/PQSBWallet.app`,
   zips it as `PQSBWallet-unsigned.ipa`, and uploads it as the
   `PQSBWallet-unsigned-ipa` workflow artifact (30-day retention).

The workflow needed no changes for the all-local rework: it builds the
Xcode project as-is, and the C/C++/Swift files are part of the project.

### Push, trigger, download — exact steps

```
# from the wallet folder, first time:
git init            # only if this folder is not already a git repo
git add .
git commit -m "PQSB Litecoin wallet + iOS app + unsigned IPA workflow"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

- **Trigger:** pushing to `main` with changes under `ios/**` (or to the
  workflow file itself) runs it automatically. Or run it manually:
  GitHub repo → Actions → "Build unsigned IPA" → Run workflow.
- **Download:** Actions → the workflow run → Artifacts →
  `PQSBWallet-unsigned-ipa` → download the zip, unzip it to get
  `PQSBWallet-unsigned.ipa`.

### Installing the unsigned IPA — read this first

**An unsigned IPA cannot be installed directly on a stock iPhone.**
iOS will refuse it. It must be re-signed and sideloaded first, for example:

- **AltStore** (free Apple ID, or a developer account): install AltStore
  on the iPhone, then use it to install / re-sign the IPA with your
  Apple ID. Free accounts: apps expire after 7 days and must be
  refreshed (AltStore does this over Wi-Fi when the PC is on).
- **SideStore**: similar, on-device re-signing with a free Apple ID.
- **A paid Apple Developer account**: re-sign with your own certificate
  (e.g. via Xcode, or `codesign` + a provisioning profile), or
  distribute via TestFlight / App Store instead of sideloading.

Do not claim the GitHub artifact installs straight from GitHub — it does
not. The workflow only proves the project builds; installation is a
separate, Apple-controlled step.

## What was verified here (and what was not)

Verified on the Linux host (see `SECURITY_FIX_TEST_RESULTS.md` for the
full log of the 2026-12-06 re-test; `TEST_RESULTS.md` holds the earlier
runs):
- **C lock core** (`PQSBCore/tests/test_lock.c`) against a deterministic
  level-80 test lock from the Python port (`PQSBCore/tests/pqsb_vector.json`,
  committed in the repo):
  script bytes, P2WSH address, `script_of_address` round-trip, `try_tx`
  finds the known solution (9/9 pairs), witness bytes match Python
  exactly (51/51), C model accepts the witness, relay rules hold,
  unsigned txid and spend wtxid match Python, job bytes and job SHA-256
  match Python, plus `script_of_address` negatives (bech32 vs bech32m,
  program lengths, short inputs). **All pass.**
- **Solver wrapper** (`PQSBCore/tests/test_solver.cpp`): the vendored CPU
  solver run in-process on a C-built job finds `HIT b=500000166` (the
  first HIT of the fee-2000 job; the wallet test shows the first HIT can
  be a bad one and is skipped); chunked `--limit`/`--from` resume works in
  the same process. **All pass.**
- **Wallet API** (`PQSBCore/tests/test_wallet.c`): fresh lock generation
  under the real level-80 limits, address round-trip from the secret blob,
  legacy-vs-real address separation, job build + validate, fee gate
  (a 5,000-litoshi template is refused), solver loop with bad-HIT
  skipping, model-checked sign, spend wtxid matches Python exactly; a wrong
  locktime refuses to sign. **All pass.**
- Two real bugs found and fixed by this verification: a garbled `(N+1)/2`
  constant and a RIPEMD-160 table missing its last entry (`R2[79]`
  should be 14 at index 75, not appended at the end). The earlier
  session's RIPEMD-160("abc") "verification" was wrong — the true test
  vector is `8eb208f7e05d987a9b044a8e98c6b087f15a0bfc`.
- The C job bytes feed the proven `search_shani_cpu` binary, which finds
  the hit in ~2 s on the host.
- Xcode project files are present and parseable; GitHub workflow YAML
  parses and its steps were checked against the project layout.

NOT verified here (cannot be, in this sandbox):
- The Swift code was not compiled on the Linux host (no swiftc/clang
  there), but it **has now been compiled by the GitHub Actions build**:
  run 47567857020 (push 813c69e, 2026-12-05) completed successfully and
  produced the unsigned IPA
  (`ios/PQSBWallet-unsigned.ipa`, 274 KB, arm64, bundle id
  `com.pqsb.litecoin.wallet`). The first three builds failed and were
  fixed on the way there: (1) PBKDF2 salt was on `Vault` instead of
  `WalletStore`; (2) Swift exclusivity — `job.count`/`raw.count` read
  inside `withUnsafeMutableBytes`; (3) a `Picker` with an optional
  selection did not type-check (replaced with a `Menu`); (4)
  `ProcessInfo.isLowPowerMode` does not exist (it is
  `isLowPowerModeEnabled`).
- No iOS build or run — no Xcode, no macOS, no iPhone, no Apple
  Developer account here. No on-device solve-time measurement: the
  5–13 / 20–40 minute iPhone estimate is an estimate from desktop CPU
  rates and the ARM-SHA instruction set, not a measurement.
- No App Store / TestFlight submission, and no sideload install test.
- No on-device test of the PWA on a real iPhone.
- No on-device test of the new Home/Send/Settings UI or of a
  multi-vault send yet. One real-phone solve was measured: ~10 s
  for a full level-80 solve (Dec 5) — a single data point, possibly
  a lucky low-try draw, not a guaranteed rate.

## Remaining limitations

- Solve times vary: 358–806 s in the tested desktop runs; on Ash's
  iPhone one full solve took ~10 s, but that may have been a lucky
  low-try draw — the UI shows progress and never promises a time.
- Vault store is now PBKDF2 + **AES-GCM** (CryptoKit) — the earlier
  PBKDF2 + HMAC stream cipher flag is resolved for the iOS app. The
  PC/web wallet still uses the old store; that flag still applies there.
- Multi-vault sends are now supported on iOS (one transaction per
  vault, no rollback of vaults already broadcast). No fee-bumping,
  no audit, no standalone Litecoin consensus verifier (inherited
  from the port).
- Direct-to-vault receive only; inscription (commit/reveal) receive path
  is still an open question.
- No background-solving guarantee (see "Honest limits first").
- No password change / vault export yet. Back up the wallet store file
  and the password separately; losing either locks the funds.
