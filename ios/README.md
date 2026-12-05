# PQSB Litecoin Wallet — iOS

**Quantum-resistant, PQSB level 80 — not uncrackable, not quantum-proof, not ECDSA-free.**
Experimental, unaudited — do not trust it with coins you cannot afford to lose.
Loss of your encrypted vault backup = funds locked forever. There is no seed
phrase and no password recovery.

The PQSB spend uses ECDSA verification as its puzzle-checking (introspection)
mechanism — it is not ECDSA-free. Every send is a level-80 PQSB spend, solved
on your own wallet server (~7–13 min, 1,060–1,103 vB, fee 2,000 litoshis,
one-use vaults). No mainnet transaction, no real LTC — regtest/testnet only
unless Ash separately approves mainnet.

## Honest limits first

- **There is no Xcode / macOS / Apple Developer account in the sandbox where
  this was built, so this iOS app was NOT compiled, signed, or run on a real
  iPhone here.** The Xcode project files were checked for completeness and
  parseability here (see "What was verified here"), but a real build has only
  ever happened on a Mac / GitHub macOS runner — see below.
- **The iPhone does not solve PQSB puzzles itself.** The solver is Python/C
  desktop code and a level-80 solve is ~6–7 billion tries. The iOS app is a
  client to a wallet server the user runs themselves (their PC, or a server
  on their own LAN / VPN). If the phone cannot reach that server, the wallet
  does nothing. Do not claim on-device solving.
- **An unsigned IPA cannot be installed directly on a stock iPhone.** It
  needs re-signing / sideloading — see "Installing the unsigned IPA" below.

## Option 1 — Use it today: PWA (Add to Home Screen)

This works right now, no Xcode, no build, no Apple account.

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

The PWA is the same `web/` UI, made mobile-ready: `viewport-fit=cover`,
`apple-mobile-web-app-capable`, theme colour, `manifest.webmanifest`,
`icons/apple-touch-icon.png` (180px) + 192/512px PWA icons, safe-area
insets, large touch targets, copy-address and cancel-send buttons.

## Option 2 — Native iOS app (SwiftUI + WKWebView)

`ios/PQSBWallet.xcodeproj` — SwiftUI shell around the same web UI in a
WKWebView, so balance / receive / send / history are the existing web
screens, not a second implementation. Native parts:

- `PQSBWalletApp.swift` — app entry point.
- `ContentView.swift` — web view + loading / error / offline states,
  Settings sheet.
- `WalletWebView.swift` — WKWebView wrapper (JavaScript on, for `app.js`
  solve-progress polling).
- `ServerSettings.swift` — server URL stored in UserDefaults, default
  `http://127.0.0.1:8765/`, editable. Warns if the URL is not a local
  address. On a real iPhone, set your PC's LAN address
  (e.g. `http://192.168.1.20:8765/`).
- `Info.plist` — `NSLocalNetworkUsageDescription`, App Transport Security
  `NSAllowsLocalNetworking` (so plain-http to a LAN server is allowed;
  the server is yours, on your network — never point it at a public /
  untrusted server), iOS 16+ deployment target, bundle id
  `com.pqsb.litecoin.wallet` (change this to your own id before signing).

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
6. In the app, open Settings and set the Server URL to your PC's LAN
   address. Start the wallet server on the PC first (see Option 1, step 1).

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

Verified in this sandbox:
- Web UI served in demo mode: `/` loads, `/api/status` returns
  `{"engine": "mock-demo", "level": 80, ...}`, `/manifest.webmanifest`
  and `/icons/apple-touch-icon.png` serve correctly, and the HTML
  contains the iOS meta tags (`viewport-fit=cover`,
  `apple-mobile-web-app-capable`, manifest + apple-touch-icon links),
  safe-area CSS, and 48px touch targets.
- Xcode project files are present and parseable: `project.pbxproj`
  (balanced braces, scheme `PQSBWallet`, bundle id
  `com.pqsb.litecoin.wallet`, iOS 16 deployment target, all 4 Swift
  files + assets + launch screen referenced), `Info.plist` (valid plist,
  ATS local-networking + local-network usage description), Swift files
  (brace balance / structure checked, not compiled).
- GitHub workflow YAML parses (yaml.safe_load) and its steps were
  checked against the project layout (project path, scheme name,
  bundle id, archive → Payload → zip → upload-artifact).

NOT verified here (cannot be, in this sandbox):
- No iOS build or run — no Xcode, no macOS, no iPhone, no Apple
  Developer account here. The first real `xcodebuild` run is on a Mac
  or the GitHub macOS runner.
- No real GitHub Actions run — the workflow has never executed on a
  runner. What could fail there: the Xcode version on the runner
  (`macos-15` image), the scheme name (`PQSBWallet`), the bundle id,
  or a Swift / storyboard issue the parse checks here cannot catch.
- No App Store / TestFlight submission, and no sideload install test.
- No on-device test of the PWA on a real iPhone (Safari "Add to Home
  Screen" flow, WKWebView local-network prompt, or the solve-progress
  polling over a real LAN).

## Remaining limitations

- Solve times vary: 358–806 s in the tested runs. The UI shows progress
  and never promises ~7 min as a bound.
- Vault store is PBKDF2 + HMAC stream cipher, **not AES-GCM** — flagged
  for replacement before any production / real-funds use.
- No multi-vault sends, no fee-bumping, no audit, no standalone Litecoin
  consensus verifier (inherited from the port).
- Direct-to-vault receive only; inscription (commit/reveal) receive path
  is still an open question.
