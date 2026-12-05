# PQSB Litecoin Wallet — PC + web, level-80 PQSB for every send

**Status: real engine wired and tested on regtest + testnet (see TEST_RESULTS.md).
Still experimental / unaudited — do not fund with coins you cannot afford to lose.
No mainnet transaction has been broadcast by this wallet; mainnet funding needs
a separate explicit approval per amount and address.**

## 0. Approval (was a blocker, now given)

Ash said in plain words on 2026-12-05 13:04 EST:
> "Yes, go ahead and run / build / test the PQSB Litecoin port code in
> ~/workspace/pqsb-ltc/pqsb-ltc-port/ to build the wallet, including regtest
> and testnet runs."

That unblocked wiring `core/pqsb_engine.py` (RealPqsbEngine) to the proven
port code, the encrypted vault store (`core/vault_store.py`), and the
regtest/testnet receive-then-send cycles recorded in TEST_RESULTS.md.
Mainnet use is NOT covered by that approval.

## 1. What this wallet is

A Litecoin wallet for PC and web where **every send is a level-80 PQSB spend**.
It is "quantum-resistant, PQSB level 80" — NOT "uncrackable", NOT "quantum-proof",
and NOT "no ECDSA". Correction (2026-12-05, found by Ash): the PQSB spend DOES use
conventional ECDSA verification. Its witness script ends with a compressed pubkey +
OP_CHECKSIG, witness item 0 is a DER ECDSA signature, and the script has 36
OP_CHECKSIGVERIFY gates (4 per position). PQSB uses ECDSA verification as its
introspection mechanism — Bitcoin Script cannot read a sighash digest except via
CHECKSIG. The final signature alone does not authorise a spend; all 9 puzzle
positions must also pass (forger bound 2^-80 per try at level 80, classical;
Grover's algorithm is not covered by that figure). The ordinary key is fresh per
lock and hidden behind the P2WSH hash until the spend reveals it. There is no
separate normal-signature send path in this wallet — every send goes through
the PQSB puzzle — but do not describe any send as ECDSA-free.

Proven facts it is built on (from the completed mainnet test, 2026-12-05):
- Level 80: 9 positions / 79 commitments / 4 pins, 1,985-byte script.
- A PQSB spend is ~1,060–1,063 vB, 51 witness items, fee 2,000 litoshis in the
  proven runs, payout = vault amount − 2,000.
- Solve time with the proven CPU solver: 442 s (mainnet) and 592 s (testnet)
  — expect ~7 minutes, show progress, never pretend it is instant.
- Broadcast that worked on mainnet: XChain encoder, with a browser User-Agent;
  plain urllib got Cloudflare 403. Litecoinspace push is the fallback.
- Mainnet proof: funding `7e603d87…b1bd0` (0.1 LTC, block 3224866) →
  PQSB spend `9c0df888…f76c` (0.09998 LTC back, block 3224872).

## 2. Design decision: receive directly to a PQSB vault

**Chosen: funds arrive directly to a fresh PQSB vault address (`ltc1q…`) per receipt.**

Trade-off, stated plainly:
- *For:* the coins are in a PQSB vault (quantum-resistant, level 80) from the moment they arrive. No second
  transaction, no second fee, no window where funds sit in a normal address.
  Every coin in the wallet is always in a vault, so every send is a PQSB spend
  with no exceptions and no "did this UTXO come from a vault?" bookkeeping.
- *Against:* receiving is slower to set up than a normal address (generating a
  level-80 lock takes work and a fresh lock file per vault), and a sender who
  pays to an old/reused vault address would be paying into a one-use lock that
  may already be spent. The wallet must therefore retire an address the moment
  its vault is spent, never show a spent vault as a receive address, and warn
  loudly if funds ever arrive to a retired address.
- *Rejected alternative:* receive to a normal address, then sweep into a vault.
  That is simpler to generate, but it leaves funds in a normal address (not in a PQSB vault)
  between receipt and sweep, costs an extra on-chain fee per receipt,
  and creates a failure mode where a sweep never happens and the wallet silently
  holds non-PQSB coins. That contradicts "PQSB for every send" in spirit, even
  if the eventual send is PQSB.

Consequence: **one vault = one UTXO = one send.** A wallet balance is a list of
unspent vaults. A send spends exactly one vault (or, in a later version, several
vaults in one transaction — not in the MVP; see §7).

## 3. How a send works, end-to-end (intended flow)

1. User picks a vault (UTXO) with enough balance, enters a destination address
   and amount. The wallet shows up front: amount, fee (2,000 litoshis in the
   proven runs — re-checked against current relay rules at send time, not
   hard-coded forever), payout, and the ~7-minute expected solve time.
2. User confirms. The wallet locks that vault (no second send from it, ever).
3. The PQSB solver runs **locally** on the user's machine (PC) or on the
   user's own backend (web — see §4). Progress is shown as tries/second and
   elapsed time; the job survives a UI refresh and can be cancelled before
   broadcast (cancelling does not spend anything; the vault stays unspent).
4. The spend transaction is built: 1 input (the vault), 1 output (destination)
   plus a change output back to a **fresh** vault if the vault held more than
   amount + fee. Change is never sent to a normal address and never back to the
   spent vault.
5. The transaction is checked against relay rules locally, then broadcast
   (XChain encoder first, litecoinspace push as fallback), then watched until
   confirmed. The spent vault is retired permanently and its lock file is kept
   only as an audit record, never reused.
6. History shows the spend txid with explorer links (litecoinspace.org).

If any step fails, the vault stays unspent (unless the transaction was already
broadcast — then the wallet must watch for it, not retry with a different spend
from the same one-use lock).

## 4. PC and web share one core

```
wallet/
  README.md            this file
  PLAN.md              detailed plan, threat model, open questions
  core/wallet_core.py  shared logic: vault store, explorer client,
                       send-job state machine, fee/progress math.
                       No UI code, no PQSB engine import here.
  core/pqsb_engine.py  RealPqsbEngine: thin wrapper over the proven port
                       code (create_vault via the qsb2 CLI; solve_spend
                       in-process so change outputs are possible).
                       A clearly-labelled MockEngine exists for UI-flow
                       demo only (PQSB_WALLET_DEMO=1).
  web/server.py        stdlib-only HTTP server serving web/index.html
                       and a small JSON API on top of core/.
  web/index.html       single-page UI: balance, receive, send, history.
  web/app.js           UI logic, progress polling.
  pc/run_pc.py         PC launcher: starts the same server on
                       localhost only, opens the system browser to it.
                       The PC app IS the web app, running locally —
                       one codebase, no drift between PC and web.
```

PC vs web, honestly:
- **PC:** secrets and lock files live on the user's disk, solver runs on the
  user's CPU, server binds to localhost only. This is the safer home for real
  funds.
- **Web:** the same UI, but the server — and therefore the secrets and the
  solver — live somewhere else. A hosted web wallet that holds PQSB secrets
  server-side is a custodial wallet in practice, whatever the UI says. The web
  version in this MVP is therefore a **remote control for a server the user
  runs themselves** (same code, same localhost model, reached over their own
  network), not a hosted service holding other people's secrets. A truly hosted
  multi-user web wallet is out of scope and would need a separate security design.

## 5. Keys, secrets, backup, recovery

- Each vault has its own lock secret. There is **no seed phrase** in this
  design — a PQSB lock is not derivable from a BIP39 seed in the proven code,
  so inventing a seed-phrase story would be false. State this in the UI.
- Secrets are stored **encrypted at rest, local only**, under a password the
  user sets at wallet creation (password-derived key, per-vault encryption).
  The proven test work stored secrets in plaintext `lock.json` mode 600 — that
  was test scaffolding, and the wallet must never do that. Plaintext secrets
  must never appear in logs, in the UI, or in any exported file.
- **Loss = locked forever.** If the encrypted vault store is lost and there is
  no backup, the LTC in those vaults can never be spent — there is no
  "forgot password / recover account". The wallet must say this at creation,
  at every receive, and before every send. Backup = an encrypted export of the
  vault store, plus the password stored separately. Test restoring from backup
  before funding with real amounts.
- **Leak = spendable by anyone.** Anyone with a vault's secret can solve and
  spend it. The wallet must never upload lock files, never paste them into a
  support message, and never sync them to a cloud drive unencrypted.

## 6. How to run

PC:
```
python3 pc/run_pc.py
# starts the local server on http://127.0.0.1:8765 and opens the browser
```

Web (self-hosted, same code):
```
python3 web/server.py --host 127.0.0.1 --port 8765
# open http://127.0.0.1:8765/ — do not expose this port publicly
```

Demo mode (fake, for UI flow only — clearly labelled in the UI, never a real send):
```
PQSB_WALLET_DEMO=1 python3 web/server.py
```

## iOS

See `ios/README.md`. Two ways in: (1) PWA — the web UI above is now
mobile-ready (safe-area, 48px targets, manifest + apple-touch-icon), so
open the server in Safari on the iPhone and Share → Add to Home Screen.
(2) **Native SwiftUI app, all local (2026-12-05 rework)** — no server:
vault generation, PQSB solving (vendored ARM-SHA CPU solver compiled
into the app) and the AES-GCM vault store all run on the phone; the only
network use is public Litecoin explorer APIs (litecoinspace.org for
balance/history, XChain encoder for broadcast). The old WKWebView client
to the PC server is deleted. The C core in `ios/PQSBCore/` is host-verified
against the Python port (see TEST_RESULTS.md, "iOS all-local rework"); the
Swift code was not compiled in the sandbox — the GitHub Actions build is
its verification step. An unsigned IPA can be built on GitHub Actions via
`.github/workflows/build-unsigned-ipa.yml` (this folder is the repo root
for that workflow); an unsigned IPA cannot be installed directly on a
stock iPhone — it needs re-signing / sideloading (AltStore / SideStore,
or a developer account).

What works today: the UI loads, balance/history read from the
litecoinspace API for addresses the user adds, the send form validates inputs
and shows the fee/progress screen, and the real engine creates vaults,
solves level-80 spends and broadcasts (regtest via the local node, testnet /
mainnet via XChain — mainnet only with a separate explicit approval).
See TEST_RESULTS.md for what has actually been run.

## 7. What is NOT yet production-safe

- PQSB itself is experimental, unaudited research. The upstream warning stands:
  do not trust it with coins you cannot afford to lose.
- No standalone consensus verifier exists for Litecoin in this port (see
  PORT_NOTES.md: no `liblitecoinconsensus`, validation was Python model +
  `testmempoolaccept` + regtest mining). The wallet inherits that gap.
- Multi-vault sends, fee estimation under mempool pressure, and handling of
  funds arriving to a retired vault are designed but not implemented.
- Vault store on PC/web is PBKDF2 + HMAC stream cipher, **not AES-GCM** —
  flagged for replacement before any production / real-funds use. The
  iOS app (all-local rework, 2026-12-05) already uses PBKDF2 + AES-GCM
  (CryptoKit); the PC/web store flag still applies there.
- No audit, no dependency pinning review, no hardened web deployment.
  Do not fund this wallet with amounts you cannot afford to lose until the
  regtest + testnet cycle (§8) has passed and Ash has reviewed the result.

## 8. Test plan (to run once §0 is approved)

1. Regtest: fresh chain, fund a vault, receive → PQSB send → confirm on the
   local node. Repeat for a send with change to a fresh vault.
2. Testnet: same cycle over the public testnet, broadcast via XChain testnet
   encoder, verify on BlockTailor / blockexplorer.one.
3. Record txids, blocks, solve times, fees in `TEST_RESULTS.md` before any
   mainnet use. Mainnet use needs a separate, explicit go-ahead per amount
   and address — never implied by this build task.
