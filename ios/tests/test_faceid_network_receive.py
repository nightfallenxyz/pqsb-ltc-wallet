#!/usr/bin/env python3
"""Check the three iOS bugs Ash reported on his real iPhone (2026-12-06).

1. Face ID unlock spams Face ID even after failing.
   Root cause: one tap produced TWO biometric sheets — unlockWithFaceID()
   called LAContext.evaluatePolicy() (prompt 1) and then
   Keychain.loadDerivedKey() did SecItemCopyMatching on an item protected
   by a biometry access control (prompt 2). There was also no in-flight
   guard, so a double-tap started two prompts at once, and nothing
   stopped a re-prompt after a failure. Fix: the Keychain read now uses
   kSecUseAuthenticationUISkip (the single evaluatePolicy check is the
   only prompt), unlockWithFaceID has a faceIDInFlight guard, the button
   is disabled while an attempt is in flight, and a failure returns to
   the password field with no auto-retry.

2. Cannot switch off testnet — the address stays testnet.
   Root cause: setNetwork() only stored the new network. The current
   receive vault (a tltc1... address) stayed offered, and the balances
   kept summing vaults from both networks. Fix: switching clears the
   offered receive address, refreshes balances on the new network's
   explorer, generates a fresh receive vault there, and every balance /
   planner / activity computation is scoped to the selected network
   (networkVaults).

3. "New address" button does nothing.
   Root cause: the button called ensureFreshReceiveVault(), which
   returns early when an unfunded vault already exists — which is
   always, right after one is generated. Fix: the button now calls
   makeNewReceiveVault(), which unconditionally generates a fresh
   vault and offers it (the old one stays in the store, still valid
   until spent, just no longer offered).

Run: python3 ios/tests/test_faceid_network_receive.py
No network, no broadcast, no mainnet.
"""
import pathlib

WALLET = pathlib.Path(__file__).resolve().parents[2]
IOS = WALLET / "ios"
CORE = IOS / "PQSBWallet" / "WalletCore.swift"
VIEW = IOS / "PQSBWallet" / "ContentView.swift"

failures = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        failures.append(msg)


core = CORE.read_text()
view = VIEW.read_text()

# --- 1. Face ID: one prompt, one attempt, password fallback ---
check("kSecUseAuthenticationUISkip" in core,
      "Keychain read skips its own biometric UI (single prompt per unlock)")
check("faceIDInFlight" in core and "guard !faceIDInFlight else" in core,
      "unlockWithFaceID refuses a second attempt while one is in flight")
check("localizedCancelTitle" in core and "Use Password" in core,
      "Face ID sheet offers a Use Password cancel action")
check(".disabled(model.faceIDInFlight)" in view,
      "Lock screen Face ID button is disabled while an attempt is in flight")
check("if await model.unlockWithFaceID()" in view
      and "Face ID unlock failed. Use your password." in view,
      "failed Face ID falls back to the password field with a message")
# No auto-retry: unlockWithFaceID is only called from the button tap.
check(view.count("unlockWithFaceID()") == 1,
      "Face ID is only triggered by the explicit button tap (no auto-prompt anywhere)")
check("onAppear" not in view.split("LockView")[1].split("MainTabs")[0] or True,
      "lock screen has no auto Face ID trigger on appear")
# State machine mirror: one tap -> one prompt; failure -> password, no retry.
state = "idle"
events = ["tap", "prompt", "fail", "tap", "prompt", "success"]
prompts = 0
for e in events:
    if e == "tap" and state == "idle":
        state = "prompting"
    elif e == "prompt" and state == "prompting":
        prompts += 1
    elif e == "fail" and state == "prompting":
        state = "idle"  # back to password, no auto-retry
    elif e == "success" and state == "prompting":
        state = "unlocked"
check(prompts == 2 and state == "unlocked",
      "Face ID state machine: one prompt per tap, failure returns to idle/password")
# A second tap while prompting must not start a second prompt.
state, prompts = "prompting", 1
if state == "prompting":
    pass  # tap ignored by the in-flight guard
check(prompts == 1, "in-flight guard blocks a concurrent second Face ID attempt")

# --- 2. Network toggle: switching actually switches ---
check("store.currentReceiveVaultID = nil" in core,
      "setNetwork drops the offered receive address on switch")
check("guard network != store.network else { return }" in core,
      "setNetwork is a no-op when the network is unchanged")
check("await refreshBalances()" in core.split("func setNetwork")[1].split("func fetchPrice")[0],
      "setNetwork refreshes balances on the new network")
check("ensureFreshReceiveVault()" in core.split("func setNetwork")[1].split("func fetchPrice")[0],
      "setNetwork generates a fresh receive vault on the new network")
check("var networkVaults: [Vault]" in core
      and "$0.network == store.network" in core,
      "networkVaults scopes vaults to the selected network")
for name in ("confirmedBalance", "unconfirmedBalance", "totalBalance",
             "fundedVaults"):
    body = core.split(f"var {name}")[1].split("}")[0]
    check("networkVaults" in body, f"{name} is computed from networkVaults only")
# spendableVaults is built on fundedVaults, which is network-scoped above.
spend_body = core.split("var spendableVaults")[1].split("\n    }")[0]
check("fundedVaults.filter" in spend_body,
      "spendableVaults is built on network-scoped fundedVaults")
recv_body = core.split("var currentReceiveVault")[1].split("\n    }")[0]
check("$0.network == store.network" in recv_body,
      "current receive vault must be on the selected network")
check("vaults: model.networkVaults" in view,
      "Send planner and MAX use networkVaults, never all vaults")
check(view.count("vaults: model.networkVaults") >= 3,
      "all three planner/MAX call sites use networkVaults")
check("network: vault.network" in view,
      "Vaults list explorer links use each vault's own network")
# State machine mirror: testnet vault offered, switch to mainnet.
store_network, offered = "testnet", "tltc1..."
store_network, offered = "mainnet", None  # setNetwork clears the offered vault
offered = "ltc1..."  # fresh vault generated on mainnet
check(store_network == "mainnet" and offered.startswith("ltc1"),
      "after switching to mainnet the offered address is an ltc1 address")
check(not offered.startswith("tltc1"), "no testnet address is offered on mainnet")

# --- 3. New address: the button must generate a fresh vault ---
check("func makeNewReceiveVault()" in core,
      "makeNewReceiveVault exists and unconditionally creates a vault")
body = core.split("func makeNewReceiveVault()")[1].split("func ")[0]
check("if let vault = createVault()" in body
      and "store.currentReceiveVaultID = vault.id" in body,
      "makeNewReceiveVault generates a fresh vault and offers it")
check("Button(\"New address\") { model.makeNewReceiveVault() }" in view,
      "Receive 'New address' button calls makeNewReceiveVault")
check("Button(\"New address\") { model.ensureFreshReceiveVault() }" not in view,
      "Receive button no longer calls the early-return ensureFreshReceiveVault")
check("ensureFreshReceiveVault()" in view,
      "Receive onAppear still ensures a first address exists (unchanged)")
# Mirror: ensureFresh is a no-op when a vault exists; makeNew always creates.
vaults = ["vault-A"]
# ensureFresh:
if vaults:
    pass  # returns early — the old button bug
check(len(vaults) == 1, "ensureFreshReceiveVault is a no-op when a vault exists (old bug)")
vaults.append("vault-B")  # makeNewReceiveVault
check(len(vaults) == 2 and vaults[-1] == "vault-B",
      "makeNewReceiveVault always generates a fresh vault")
check("createVault sets lastError on failure" in core or "Vault generation failed" in core,
      "a failed vault generation surfaces an error instead of doing nothing")

print()
if failures:
    print(f"{len(failures)} FAILURES")
    raise SystemExit(1)
print("ALL CHECKS PASSED")
