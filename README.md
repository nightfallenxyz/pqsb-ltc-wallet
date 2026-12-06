# PQSB Litecoin Wallet

A Litecoin wallet where every send is a PQSB spend. PC, web, and iOS, one codebase at the core.

PQSB — Practical Quantum-Safe Bitcoin, from Espresso Systems — locks coins in a hash puzzle instead of a normal signature. To spend, the wallet has to solve that puzzle and reveal the secret numbers. It's experimental, unaudited research, and this wallet says so everywhere it matters. It is quantum-resistant, not uncrackable.

## What it does

- **One balance.** Your total across all your vaults, confirmed and unconfirmed shown separately. Vaults themselves live under Settings, out of the way.
- **Receive to a fresh vault.** Every receive gives you a new PQSB vault address. A vault is one-time use: once it's spent, it's retired and never shown again.
- **Send with PQSB, every time.** There's no normal-signature send path. Pick an amount, confirm, the wallet solves the puzzle locally and broadcasts. Change goes to a fresh vault, never back to the one you just spent.
- **Send from multiple vaults.** If an amount is bigger than any single vault, the wallet spends several vaults at once, largest first. Each one is its own PQSB transaction with its own fee. If one fails after others already went out, those stay sent — the app tells you exactly which ones went through.
- **MAX button.** Fills the most you can send: your total balance minus the fee for each vault the send will use.
- **All local.** The solver runs on your own machine or phone. The only network calls are to public Litecoin explorer APIs for balance, history, and broadcast. No account, no server holding your secrets.

## How a send works

1. You enter a destination and amount. The wallet shows the amount, the fee, how many vaults it will use, and the expected solve time.
2. You confirm. The wallet locks those vaults so nothing else can spend them.
3. It solves each vault's puzzle locally and builds the transaction: one input per vault, one output to the destination, change to a fresh vault if there's any left.
4. It broadcasts (XChain encoder first, litecoinspace push as fallback) and watches for confirmation. Spent vaults are retired for good.

A solve takes minutes on a PC — the proven runs took 162 to 806 seconds. On iPhone it has been observed around 10 seconds, but solve times vary a lot from one puzzle to the next, so nothing here promises a time.

## The honest bit about the cryptography

PQSB still uses ECDSA verification inside the puzzle. The witness script ends with a public key and OP_CHECKSIG, and the script uses CHECKSIGVERIFY gates to check the puzzle openings. That's how Bitcoin Script reads a transaction digest — there's no other way to do it in script today, on Litecoin or Bitcoin. The final signature alone doesn't authorise a spend; all 9 puzzle positions have to pass too, and the key is fresh for each vault and hidden behind the vault's hash until the spend reveals it.

So: quantum-resistant, PQSB level 80. Not ECDSA-free, not quantum-proof, not uncrackable. The 2^-80 forger figure is classical — Grover's algorithm isn't covered by it — and there's no machine-checked proof yet.

Level 80 means 9 positions, 79 commitments, 4 pins, a 1,985-byte script. A spend is about 1,060 vB, 51 witness items, and the fee in the proven runs was 2,000 litoshis per vault spent.

## Keys and backup

There is no seed phrase. Each vault has its own secret, and the vault store is encrypted at rest under a password you set — AES-256-GCM on PC/web and on iOS, with the key derived by PBKDF2.

Lose the encrypted store and the password, and the coins in those vaults are locked forever. There is no recovery. Back up the encrypted store and keep the password somewhere separate, and test restoring from the backup before you put real amounts in.

Anyone with a vault's secret can spend it. The wallet never uploads vault files, never puts secrets in logs, and never shows them in the UI.

## Running it

PC and web share the same core. The PC app is just the web app running locally on your own machine.

```sh
python3 -m venv .venv
.venv/bin/pip install cryptography

# PC — starts a local server and opens the browser
.venv/bin/python pc/run_pc.py

# web, self-hosted — same code, do not expose the port publicly
.venv/bin/python web/server.py --host 127.0.0.1 --port 8765
```

The server binds to localhost only. A hosted web wallet holding other people's vault secrets would be custodial in practice, so this isn't that — run it yourself.

### iOS

See `ios/README.md`. The native app is all local: vaults, solving, and storage all run on the phone. The only network use is the public explorer APIs, same as above.

An unsigned IPA can be built on GitHub Actions (`.github/workflows/build-unsigned-ipa.yml`). Unsigned means it won't install straight onto a stock iPhone — it needs sideloading with AltStore or SideStore, or a developer account.

## Proven so far

- **Mainnet, PC:** 0.1 LTC into a vault, then a PQSB spend of 0.09998 LTC back, confirmed in block 3224872. Funding `7e603d87…`, spend `9c0df888…`.
- **Mainnet, iOS:** a 0.03 LTC PQSB spend from the phone, confirmed in block 3224955. Spend `06b72103…`.
- **Testnet and regtest:** full receive-and-send cycles, including sends with change to a fresh vault. Details, txids, and solve times are in `TEST_RESULTS.md`.

No mainnet transaction is ever broadcast by this wallet without a separate explicit go-ahead per amount and address.

## What's not production-safe yet

- PQSB is experimental and unaudited. Don't put in coins you can't afford to lose.
- There's no standalone Litecoin consensus verifier in this port — validation was the Python model plus `testmempoolaccept` plus regtest mining.
- No independent security audit of the wallet itself.
- No fee-bumping yet, and no handling for funds sent to a retired vault beyond warning you about it.

If any of that changes, this file gets updated with it.
