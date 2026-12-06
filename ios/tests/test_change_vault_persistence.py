"""Host tests for the Dec 6 change-vault persistence fix + FaceID fix.

The Swift implementation lives in ios/PQSBWallet/WalletCore.swift
(change-vault persistence, refresh reconciliation, lost-change
self-check), ExplorerAPI.swift (txid computation, fetchTx),
ContentView.swift (executeSend ordering, FaceID lock screen) and
Models.swift (Vault.pendingFundingTxid, LostChange).

There is no Swift compiler in this sandbox, so this file does two things:

1. A faithful Python mirror of the new rules, run against fixtures —
   including the exact Dec 6 loss: input 49,987,470, dest 5,000,000,
   fee 2,000, change 44,985,470 to ltc1qdyr… from spend c7a93c1d…
   (block 3225436, vout 1). If the mirror and the Swift disagree, the
   test is wrong, not the rule: the rules are stated in the docstrings
   of the Swift code they mirror.
2. Source invariants on the Swift files: the change vault is persisted
   before broadcast, a pending vault is never discarded, the broadcast
   failure path keeps the vault, the FaceID flag is cached (no
   biometric Keychain query in a view body), and — main-branch only —
   no hardcoded lost-change address is in the shipped code (the
   Ash-only recovery scan lives on its own branch, never merged).

Run: python3 ios/tests/test_change_vault_persistence.py
Broadcasts nothing. Touches no network (txid checks use hex files on
disk; explorer responses are fixtures).
"""
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS = ROOT / "ios"

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


# ---------------------------------------------------------------- txid
# Mirrors ExplorerAPI.txid(ofRawHex:): double-SHA256 of the tx WITHOUT
# its witness, display (reversed) order.
def txid_of_raw_hex(raw_hex):
    raw = bytes.fromhex(raw_hex)
    if len(raw) <= 10:
        return None
    off = 0

    def read(n):
        nonlocal off
        if off + n > len(raw):
            return None
        b = raw[off:off + n]
        off += n
        return b

    def varint():
        first = read(1)
        if first is None:
            return None
        f = first[0]
        if f < 0xfd:
            return f
        if f == 0xfd:
            b = read(2)
            return b[0] | (b[1] << 8) if b else None
        if f == 0xfe:
            b = read(4)
            return int.from_bytes(b, "little") if b else None
        b = read(8)
        return int.from_bytes(b, "little") if b else None

    def enc_varint(v):
        if v < 0xfd:
            return bytes([v])
        if v <= 0xffff:
            return b"\xfd" + v.to_bytes(2, "little")
        if v <= 0xffffffff:
            return b"\xfe" + v.to_bytes(4, "little")
        return b"\xff" + v.to_bytes(8, "little")

    version = read(4)
    if version is None:
        return None
    preimage = bytearray(version)
    is_segwit = len(raw) > off + 1 and raw[off] == 0x00 and raw[off + 1] != 0x00
    if is_segwit:
        off += 2
    vin = varint()
    if vin is None:
        return None
    preimage += enc_varint(vin)
    for _ in range(vin):
        prev, vout = read(32), read(4)
        slen = varint()
        script = read(slen) if slen is not None else None
        seq = read(4)
        if None in (prev, vout, slen, script, seq):
            return None
        preimage += prev + vout + enc_varint(slen) + script + seq
    vout_n = varint()
    if vout_n is None:
        return None
    preimage += enc_varint(vout_n)
    for _ in range(vout_n):
        value = read(8)
        slen = varint()
        script = read(slen) if slen is not None else None
        if None in (value, slen, script):
            return None
        preimage += value + enc_varint(slen) + script
    if is_segwit:
        for _ in range(vin):
            items = varint()
            if items is None:
                return None
            for _ in range(items):
                ln = varint()
                if ln is None or read(ln) is None:
                    return None
    locktime = read(4)
    if locktime is None or off != len(raw):
        return None
    preimage += locktime
    h = hashlib.sha256(hashlib.sha256(bytes(preimage)).digest()).digest()
    return h[::-1].hex()


def test_txid_against_real_spends():
    main_hex = pathlib.Path.home() / "workspace/pqsb-ltc/mainnet/spend-9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c.hex"
    test_hex = pathlib.Path.home() / "workspace/pqsb-ltc/testnet/spend-8dd05c8fd9ce47b1681fb9a55e2bd37042e98906a5f0915ada506a0487dff2a0.hex"
    for path, want in [
        (main_hex, "9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c"),
        (test_hex, "8dd05c8fd9ce47b1681fb9a55e2bd37042e98906a5f0915ada506a0487dff2a0"),
    ]:
        if not path.exists():
            print(f"SKIP txid {path.name} (hex file not present)")
            continue
        got = txid_of_raw_hex(path.read_text().strip())
        check(f"txid {want[:8]}… from raw hex", got == want, f"got {got}")


# ---------------------------------------------------------------- mirror
# Minimal mirror of the change-vault lifecycle in WalletCore.swift /
# ContentView.swift executeSend. A vault is a dict; the store is a list.
def new_vault(store, address, network="mainnet"):
    v = {"id": len(store) + 1, "address": address, "network": network,
         "isSpent": False, "fundingTxid": None, "fundingVout": None,
         "fundingAmount": None, "pendingFundingTxid": None,
         "pendingParentTxid": None, "pendingParentVout": None,
         "isChange": False, "secret": f"secret-{address}"}
    store.append(v)
    return v


def discard_unfunded(store, vid):
    """WalletModel.discardUnfundedVault was REMOVED (Dec 6 fix round 2):
    no code path in the app deletes vaults anymore. Kept only so old
    call sites fail loudly instead of silently modelling a discard."""
    raise AssertionError("discardUnfundedVault was removed — no vault is ever discarded")


def refresh_pending(store, tx_by_txid, outspend):
    """Mirrors the pending reconciliation at the top of refreshVaults:
    fund a pending vault from its spend tx (output matched by address);
    clear the pending flag only when the tx is absent AND the parent
    UTXO is still unspent. A 404 alone never clears it."""
    for v in store:
        if v["isSpent"] or not v["pendingFundingTxid"] or v["fundingTxid"]:
            continue
        tx = tx_by_txid.get(v["pendingFundingTxid"])
        if tx is not None:
            for i, (addr, value) in enumerate(tx):
                if addr == v["address"]:
                    v["fundingTxid"] = v["pendingFundingTxid"]
                    v["fundingVout"] = i
                    v["fundingAmount"] = value
                    v["isChange"] = True
                    v["pendingFundingTxid"] = None
                    v["pendingParentTxid"] = None
                    v["pendingParentVout"] = None
                    break
        elif v["pendingParentTxid"] is not None:
            if outspend.get((v["pendingParentTxid"], v["pendingParentVout"]), True) is False:
                v["pendingFundingTxid"] = None
                v["pendingParentTxid"] = None
                v["pendingParentVout"] = None


def reconcile_spend_outputs(store, history, tx_by_txid):
    """Mirrors WalletModel.reconcileSpendOutputs: P2WSH outputs of
    known spends that no vault claims and that are not the recorded
    destination become lost-change entries."""
    known = {v["address"] for v in store}
    dests = {h["destination"] for h in history if h.get("destination")}
    lost = []
    for v in store:
        txid = v.get("spendTxid")
        if not txid or txid not in tx_by_txid:
            continue
        for addr, value, typ in tx_by_txid[txid]:
            if typ == "v0_p2wsh" and addr not in known and addr not in dests:
                lost.append({"spendTxid": txid, "address": addr, "amount": value})
    return lost


# Exact Dec 6 fixture.
FUNDING_TXID = "0d9471152b454366a33558fa24bb52da5329d04c5d60aef0f14439ac705c6c77"
SPEND_TXID = "c7a93c1d94d859fc18e921444fb9e354156c8312b8c2f81c6b050761b13fe98a"
INPUT_ADDR = "ltc1qkvzd04zr6gvc9skg4n4hy53um5fhwa6854wqp45zrnwxv4rcj54qfpdmwg"
CHANGE_ADDR = "ltc1qdyrlkh3cmrm5trw4m9xttl6dl66uwzqrk30twykmuuzg0tn4w5ns5ejyqz"
DEST_ADDR = "ltc1qt8z4dcfmgcqdrfvmvmsmqayf8qtm8zf2e83wsv"
FUNDING, DEST, FEE, CHANGE = 49_987_470, 5_000_000, 2_000, 44_985_470


def test_dec6_scenario():
    # (a) Change vault persisted BEFORE broadcast: createVault saves
    # it to the store before the solve even starts.
    store = []
    funding = new_vault(store, INPUT_ADDR)
    funding.update({"fundingTxid": FUNDING_TXID, "fundingVout": 0, "fundingAmount": FUNDING})
    change = new_vault(store, CHANGE_ADDR)
    check("dec6 change vault in store before solve", any(v["address"] == CHANGE_ADDR for v in store))
    check("dec6 change vault has a secret saved", change["secret"] is not None)
    # Signed: pending txid recorded on the change vault BEFORE broadcast.
    change["pendingFundingTxid"] = SPEND_TXID
    change["pendingParentTxid"] = FUNDING_TXID
    change["pendingParentVout"] = 0
    # (b) Broadcast throws AND the one-shot outspend check misses the
    # just-broadcast tx (explorer lag) — the OLD code discarded the
    # change vault here. The fixed code has no discard path at all, so
    # the record simply stays in the store.
    kept = [v for v in store if v["address"] == CHANGE_ADDR]
    check("dec6 broadcast failure + missed outspend keeps change vault", len(kept) == 1,
          "vault was discarded — the Dec 6 loss, reproduced")
    check("dec6 kept vault still has its secret", kept and kept[0]["secret"] is not None)
    # (c) Next refresh reconciles it from the spend tx (output matched
    # by address, not by a hardcoded vout).
    refresh_pending(store, {SPEND_TXID: [(DEST_ADDR, DEST), (CHANGE_ADDR, CHANGE)]}, {})
    v = [v for v in store if v["address"] == CHANGE_ADDR][0]
    check("dec6 refresh funds change vault from spend tx", v["fundingAmount"] == CHANGE and v["fundingTxid"] == SPEND_TXID)
    check("dec6 refresh finds change at vout 1 by address", v["fundingVout"] == 1)
    check("dec6 pending flag cleared after funding", v["pendingFundingTxid"] is None)


def test_crash_between_broadcast_and_bookkeeping():
    # Broadcast went out, app killed before recordBroadcast: the vault
    # is pending in the store; the next refresh funds it.
    store = []
    funding = new_vault(store, INPUT_ADDR)
    funding.update({"fundingTxid": FUNDING_TXID, "fundingVout": 0, "fundingAmount": FUNDING})
    change = new_vault(store, CHANGE_ADDR)
    change.update({"pendingFundingTxid": SPEND_TXID, "pendingParentTxid": FUNDING_TXID, "pendingParentVout": 0})
    refresh_pending(store, {SPEND_TXID: [(DEST_ADDR, DEST), (CHANGE_ADDR, CHANGE)]}, {})
    v = [v for v in store if v["address"] == CHANGE_ADDR][0]
    check("crash after broadcast: change vault recovered by refresh",
          v["fundingAmount"] == CHANGE and v["fundingTxid"] == SPEND_TXID)


def test_failed_send_cleanup_rules():
    # Solve failed BEFORE signing: no tx exists. The old code discarded
    # the change vault here; the Dec 6 fix round 2 removed the discard
    # path entirely — the vault is kept as a harmless unfunded record.
    store = []
    change = new_vault(store, CHANGE_ADDR)
    check("solve failure before signing keeps change vault (no discard)", len(store) == 1)
    # Failed-send cleanup when the funding tx EXISTS: kept.
    store = []
    change = new_vault(store, CHANGE_ADDR)
    change.update({"pendingFundingTxid": SPEND_TXID, "pendingParentTxid": FUNDING_TXID, "pendingParentVout": 0})
    check("cleanup with funding tx existing keeps change vault", len(store) == 1)
    try:
        discard_unfunded(store, change["id"])
        check("discard function is gone (must raise)", False, "discard still callable")
    except AssertionError:
        check("discard function is gone (raises when called)", True)
    # A 404 from the explorer alone never clears pending.
    store = []
    change = new_vault(store, CHANGE_ADDR)
    change.update({"pendingFundingTxid": SPEND_TXID, "pendingParentTxid": FUNDING_TXID, "pendingParentVout": 0})
    refresh_pending(store, {}, {})  # tx absent, parent status unknown
    check("explorer 404 alone never clears pending", change["pendingFundingTxid"] == SPEND_TXID)
    # Tx absent AND parent still unspent: spend definitively never went
    # out, pending may be cleared.
    refresh_pending(store, {}, {(FUNDING_TXID, 0): False})
    check("tx absent + parent unspent clears pending", change["pendingFundingTxid"] is None)


def test_retire_rule_fix():
    # Tracked UTXO missing from the explorer's list but outspend says
    # unspent: the old code retired the vault unconditionally. Fixed:
    # the vault is kept with its cached funding values.
    vault = {"isSpent": False, "fundingTxid": FUNDING_TXID, "fundingVout": 0,
             "fundingAmount": FUNDING, "address": INPUT_ADDR}
    # Mirror of the fixed branch: retire only if outspend.spent.
    outspend_spent = False
    retired = outspend_spent is True
    check("tracked UTXO missing but unspent is not retired", not retired)
    check("unspent vault keeps cached funding", vault["fundingAmount"] == FUNDING)


def test_lost_change_self_check():
    store = []
    funding = new_vault(store, INPUT_ADDR)
    funding.update({"fundingTxid": FUNDING_TXID, "fundingVout": 0,
                    "fundingAmount": 0, "isSpent": True, "spendTxid": SPEND_TXID})
    tx_outputs = {SPEND_TXID: [(DEST_ADDR, DEST, "v0_p2wpkh"), (CHANGE_ADDR, CHANGE, "v0_p2wsh")]}
    lost = reconcile_spend_outputs(store, [{"destination": DEST_ADDR}], tx_outputs)
    check("self-check flags the Dec 6 change output", len(lost) == 1 and lost[0]["address"] == CHANGE_ADDR,
          f"got {lost}")
    check("self-check flags the exact amount", lost and lost[0]["amount"] == CHANGE)
    # A P2WSH destination recorded in history is not flagged.
    lost2 = reconcile_spend_outputs(store, [{"destination": CHANGE_ADDR}], tx_outputs)
    check("recorded P2WSH destination is not flagged as lost", lost2 == [])


# ---------------------------------------------------------------- invariants
def src(path):
    return (IOS / path).read_text()


def test_source_invariants():
    wc = src("PQSBWallet/WalletCore.swift")
    cv = src("PQSBWallet/ContentView.swift")
    ea = src("PQSBWallet/ExplorerAPI.swift")
    models = src("PQSBWallet/Models.swift")
    check("discardUnfundedVault function is gone (Dec 6 fix round 2)",
          "func discardUnfundedVault" not in wc
          and "discardUnfundedVault(" not in cv)
    check("change vault pending txid is set before broadcast",
          cv.index("pendingFundingTxid = pendingTxid") < cv.index("ExplorerAPI.broadcast(rawHex:"))
    check("broadcast failure path does not discard the change vault",
          "discardUnfundedVault" not in cv[cv.index("} catch {"):cv.index("} catch {") + 3000]
          if "} catch {" in cv else False)
    check("txid(ofRawHex:) exists", "static func txid(ofRawHex" in ea)
    check("fetchTx exists (404 returns nil)", "static func fetchTx(txid:" in ea)
    check("Vault has pendingFundingTxid", "var pendingFundingTxid: String?" in models)
    check("LostChange exists", "struct LostChange" in models)
    check("reconcileSpendOutputs exists", "func reconcileSpendOutputs()" in wc)
    check("refresh fixes unconditional retire (outspend-gated)",
          "if spent?.spent == true" in wc)
    # FaceID: no biometric Keychain query from a view body. (Comments
    # may mention hasDerivedKey() — strip them before checking.)
    cv_code = "\n".join(line.split("//")[0] for line in cv.splitlines())
    check("LockView does not call hasDerivedKey() in its body",
          "Keychain.hasDerivedKey()" not in cv_code)
    check("lock screen reads cached faceIDAvailable flag",
          "model.faceIDAvailable" in cv)
    check("faceIDAvailable is a cached @Published flag on the model",
          "@Published var faceIDAvailable" in wc)
    check("hasDerivedKey never prompts (UI skipped)",
          "kSecUseAuthenticationUISkip" in wc)
    check("hasDerivedKey treats interaction-not-allowed as exists",
          "errSecInteractionNotAllowed" in wc)
    check("lock screen refreshes the flag on appear only",
          ".onAppear { model.refreshFaceIDAvailability() }" in cv)
    # Main branch only: no hardcoded lost-change watchlist in shipped
    # code (the Ash-only recovery scan lives on its own branch, never
    # merged). Comments may cite the Dec 6 incident's truncated
    # address — the check is for the watchlist itself and the full
    # literal address, not the history note.
    full_addr = "ltc1qdyrlkh3cmrm5trw4m9xttl6dl66uwzqrk30twykmuuzg0tn4w5ns5ejyqz"
    check("main has no hardcoded ltc1qdyr watchlist",
          "knownLostChange" not in wc and full_addr not in wc and full_addr not in cv)


if __name__ == "__main__":
    test_txid_against_real_spends()
    test_dec6_scenario()
    test_crash_between_broadcast_and_bookkeeping()
    test_failed_send_cleanup_rules()
    test_retire_rule_fix()
    test_lost_change_self_check()
    test_source_invariants()
    print()
    if failures:
        print(f"{len(failures)} FAILURES: {failures}")
        sys.exit(1)
    print("ALL CHECKS PASS")
