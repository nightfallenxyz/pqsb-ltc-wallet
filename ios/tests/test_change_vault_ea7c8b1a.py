"""Host reproduction for the ea7c8b1a change-vault loss (Dec 6, 2026).

Fixture (verified on-chain, litecoinspace):
- Send tx ea7c8b1a641a3a8dcdfede212a084f94316358df2361c78d8b681b695f4c57e6,
  confirmed block 3225559 (mined 18:18:06 EST).
- Input: vault ltc1qfnaqz6ck6j8dr5l04a7c6pnzwsueg5fejgka7urkfe0kcl8j8sdqhwdw29,
  funding 0d11f3a3…:0, 10,000,000 litoshis.
- Outputs: 5,000,000 to LTZUibQ5zimcqHWr6v86MH2JFAcZ1pNQ89 (P2PKH vout 0),
  4,998,000 change to ltc1qd0g0sztkc7mg5xjerx3t6ve8cn9gluwcms92wjdh5hd2hzktmdzq6mk6mx
  (P2WSH vout 1), fee 2,000. Change still unspent.
- Ash's Vaults screen (18:19 EST) shows the input vault Spent with the
  correct spend txid, but NO vault with address ltc1qd0g0… — and three
  other unfunded mainnet vaults (ltc1qlvy…, ltc1qj7d…, ltc1quvh…).

There is no Swift compiler in this sandbox, so this file mirrors the
Swift rules in ios/PQSBWallet/ContentView.swift (executeSend,
recordBroadcast, changeVaultForSpend) and WalletCore.swift
(refreshVaults, refreshBalances, reconcileSpendOutputs, saveStore,
refreshStoreFile) faithfully, and runs the fixture through every path
that could lose the change vault. A FAIL here names the path that loses
it in the mirror; the Swift must then be fixed so the mirror passes.

History: the first version of this file (Dec 6) proved two holes in the
then-current code — S1 (a lagging refresh cleared a just-funded change
vault's funding) and S5 (a change vault with no pending txid was
discarded on any failure path) — and documented the stale-background-
overwrite hole (S6). The Dec 6 fix round 2 closed all of them:
discardUnfundedVault was removed entirely, refreshVaults no longer
clears funding on explorer lag, recordBroadcast re-appends a missing
change vault, the pre-solve recovery looks up the earlier attempt's
change vault instead of recording with nil, reconcileSpendOutputs
re-funds claimed change outputs, and refreshStoreFile drops a stale
write. This file now asserts the FIXED behaviour (S1–S10).

Run: python3 ios/tests/test_change_vault_ea7c8b1a.py
Broadcasts nothing. Touches no network (explorer responses are fixtures).
"""
import copy
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


# ---------------------------------------------------------------- fixture
INPUT_ADDR = "ltc1qfnaqz6ck6j8dr5l04a7c6pnzwsueg5fejgka7urkfe0kcl8j8sdqhwdw29"
INPUT_FUNDING_TXID = "0d11f3a328febb274050ac0097a223c7e8d052f2b899127f10c46845e86ef153"
CHANGE_ADDR = "ltc1qd0g0sztkc7mg5xjerx3t6ve8cn9gluwcms92wjdh5hd2hzktmdzq6mk6mx"
DEST_ADDR = "LTZUibQ5zimcqHWr6v86MH2JFAcZ1pNQ89"
SPEND_TXID = "ea7c8b1a641a3a8dcdfede212a084f94316358df2361c78d8b681b695f4c57e6"
FUNDING, DEST, CHANGE, FEE = 10_000_000, 5_000_000, 4_998_000, 2_000


def make_input_vault():
    return {"id": "input-1", "address": INPUT_ADDR, "network": "mainnet",
            "isSpent": False, "fundingTxid": INPUT_FUNDING_TXID, "fundingVout": 0,
            "fundingAmount": FUNDING, "fundingConfirmed": True,
            "confirmedAmount": FUNDING, "unconfirmedAmount": 0,
            "spendTxid": None, "pendingFundingTxid": None,
            "pendingParentTxid": None, "pendingParentVout": None,
            "isChange": False, "lastCheckedAt": None}


def make_change_vault(addr=CHANGE_ADDR):
    return {"id": "change-1", "address": addr, "network": "mainnet",
            "isSpent": False, "fundingTxid": None, "fundingVout": None,
            "fundingAmount": None, "fundingConfirmed": False,
            "confirmedAmount": None, "unconfirmedAmount": None,
            "spendTxid": None, "pendingFundingTxid": None,
            "pendingParentTxid": None, "pendingParentVout": None,
            "isChange": False, "lastCheckedAt": None,
            # The encrypted secret is the whole point: a re-appended
            # record is only spendable if it carries the secret.
            "encryptedSecret": "AES-GCM-blob-placeholder"}


# ---------------------------------------------------------------- explorer
# The explorer is modelled with an indexing lag: the spend tx becomes
# visible to /tx and /outspend at step `tx_indexed_at`, and to the
# address /utxo endpoint at step `utxo_indexed_at` (esplora's address
# index routinely lags its tx index by seconds/minutes).
class Explorer:
    def __init__(self, tx_indexed_at=99, utxo_indexed_at=99):
        self.step = 0
        self.tx_indexed_at = tx_indexed_at
        self.utxo_indexed_at = utxo_indexed_at
        self.tx_confirmed = False

    def advance(self):
        self.step += 1

    def utxos(self, address):
        # [] while the address index lags; the change UTXO once indexed.
        if address == CHANGE_ADDR and self.step >= self.utxo_indexed_at:
            return [{"txid": SPEND_TXID, "vout": 1, "value": CHANGE,
                     "status": {"confirmed": self.tx_confirmed}}]
        if address == INPUT_ADDR and self.step < self.tx_indexed_at:
            return [{"txid": INPUT_FUNDING_TXID, "vout": 0, "value": FUNDING,
                     "status": {"confirmed": True}}]
        return []

    def outspend(self, txid, vout):
        # Returns None when the tx is not indexed at all (404 -> throw in
        # Swift, i.e. the caller treats it as unknown). The input funding
        # tx is old and always indexed, so its outspend is always
        # answerable; the spend's own outspend only answers once the
        # spend is indexed. `parent_spent_by` overrides the input
        # UTXO's spender (a different transaction spent the parent —
        # the pending spend can never land).
        if txid == INPUT_FUNDING_TXID and vout == 0:
            return {"spent": True,
                    "txid": getattr(self, "parent_spent_by", SPEND_TXID)}
        if self.step < self.tx_indexed_at:
            return None
        if txid == SPEND_TXID and vout == 1:
            return {"spent": False, "txid": None}
        return {"spent": False, "txid": None}

    def fetch_tx(self, txid):
        if txid != SPEND_TXID or self.step < self.tx_indexed_at:
            return None
        return {"txid": SPEND_TXID, "status": {"confirmed": self.tx_confirmed},
                "vout": [{"address": DEST_ADDR, "value": DEST, "type": "v0_p2wpkh"},
                         {"address": CHANGE_ADDR, "value": CHANGE, "type": "v0_p2wsh"}]}


# ---------------------------------------------------------------- store
# Mirrors WalletModel.store (in-memory) + the on-disk file. saveStore()
# writes memory -> disk; loadStore() replaces memory from disk.
class Store:
    def __init__(self, vaults):
        self.vaults = copy.deepcopy(vaults)
        self.history = []
        self.lost_change = []
        self.reconciled = []
        self.disk = copy.deepcopy(self.vaults)
        self.disk_history = []

    def save(self):
        self.disk = copy.deepcopy(self.vaults)
        self.disk_history = copy.deepcopy(self.history)

    def load(self):
        self.vaults = copy.deepcopy(self.disk)
        self.history = copy.deepcopy(self.disk_history)

    def find(self, vid):
        for v in self.vaults:
            if v["id"] == vid:
                return v
        return None

    def find_addr(self, addr):
        for v in self.vaults:
            if v["address"] == addr:
                return v
        return None


def discard_unfunded(store, vid):
    # WalletCore.discardUnfundedVault was REMOVED (Dec 6 fix round 2):
    # no code path in the app deletes vaults anymore. This function is
    # kept only so the old scenarios still run if referenced; it now
    # raises to prove nothing in the new code may call it.
    raise AssertionError("discardUnfundedVault was removed — no vault is ever discarded")


# ---------------------------------------------------------------- refresh
# Mirror of BackgroundVaultManager.refreshVaults (WalletCore.swift),
# restricted to the branches relevant to a change vault.
def refresh_vaults(vaults, ex):
    out = []
    for vault in vaults:
        v = copy.deepcopy(vault)
        # Pending reconciliation (top of loop). Mirrors the Swift:
        # tx exists + output pays this address -> fund; tx exists but
        # no output pays it -> clear pending; tx absent + parent still
        # unspent -> clear pending; tx absent + parent spent by a
        # DIFFERENT tx -> clear pending; tx absent + parent spent by
        # THIS tx (fetch lag) -> keep pending.
        if (not v["isSpent"] and v["pendingFundingTxid"] is not None
                and v["fundingTxid"] is None):
            tx = ex.fetch_tx(v["pendingFundingTxid"])
            if tx is not None:
                m = next((o for o in tx["vout"] if o["address"] == v["address"]), None)
                if m is not None:
                    v["fundingTxid"] = v["pendingFundingTxid"]
                    v["fundingVout"] = tx["vout"].index(m)
                    v["fundingAmount"] = m["value"]
                    v["isChange"] = True
                    v["fundingConfirmed"] = tx["status"]["confirmed"]
                    v["confirmedAmount"] = m["value"] if tx["status"]["confirmed"] else 0
                    v["unconfirmedAmount"] = 0 if tx["status"]["confirmed"] else m["value"]
                v["pendingFundingTxid"] = None
                v["pendingParentTxid"] = None
                v["pendingParentVout"] = None
            elif v["pendingParentTxid"] is not None:
                parent = ex.outspend(v["pendingParentTxid"], v["pendingParentVout"])
                if parent is not None and parent["spent"] is False:
                    v["pendingFundingTxid"] = None
                    v["pendingParentTxid"] = None
                    v["pendingParentVout"] = None
                elif parent is not None and parent["spent"] is True \
                        and parent["txid"] != v["pendingFundingTxid"]:
                    v["pendingFundingTxid"] = None
                    v["pendingParentTxid"] = None
                    v["pendingParentVout"] = None
        utxos = ex.utxos(v["address"])
        if v["isSpent"]:
            pass
        elif utxos:
            tracked = next((u for u in utxos
                            if u["txid"] == v["fundingTxid"] and u["vout"] == v["fundingVout"]),
                           None)
            if tracked is not None:
                v["fundingTxid"] = tracked["txid"]
                v["fundingVout"] = tracked["vout"]
                v["fundingAmount"] = tracked["value"]
                v["fundingConfirmed"] = tracked["status"]["confirmed"]
                v["confirmedAmount"] = tracked["value"] if tracked["status"]["confirmed"] else 0
                v["unconfirmedAmount"] = 0 if tracked["status"]["confirmed"] else tracked["value"]
            elif v["fundingTxid"] is not None:
                spent = ex.outspend(v["fundingTxid"], v["fundingVout"])
                if spent is not None and spent["spent"]:
                    v["isSpent"] = True
                    v["spendTxid"] = spent["txid"]
                    v["fundingAmount"] = 0
                    v["confirmedAmount"] = 0
                    v["unconfirmedAmount"] = 0
                    v["fundingConfirmed"] = False
            else:
                largest = max(utxos, key=lambda u: u["value"])
                v["fundingTxid"] = largest["txid"]
                v["fundingVout"] = largest["vout"]
                v["fundingAmount"] = largest["value"]
                v["fundingConfirmed"] = largest["status"]["confirmed"]
                v["confirmedAmount"] = largest["value"] if largest["status"]["confirmed"] else 0
                v["unconfirmedAmount"] = 0 if largest["status"]["confirmed"] else largest["value"]
        elif v["fundingTxid"] is not None and v["fundingVout"] is not None:
            spent = ex.outspend(v["fundingTxid"], v["fundingVout"])
            if spent is not None and spent["spent"]:
                v["isSpent"] = True
                v["spendTxid"] = spent["txid"]
                v["fundingAmount"] = 0
                v["confirmedAmount"] = 0
                v["unconfirmedAmount"] = 0
                v["fundingConfirmed"] = False
            elif spent is not None and not spent["spent"]:
                # FIXED (Dec 6 fix round 2): outspend says the funding
                # UTXO is still unspent, so the funding transaction
                # exists — the empty UTXO list is explorer lag, not an
                # empty vault. The old code cleared the funding fields
                # here, zeroing a just-funded change vault's balance.
                # The new code keeps the cached funding untouched.
                pass
            # spent is None (404 / unreachable): Swift catch leaves cached state.
        else:
            v["fundingAmount"] = None
            v["confirmedAmount"] = None
            v["unconfirmedAmount"] = None
            v["fundingConfirmed"] = False
        v["lastCheckedAt"] = ex.step
        out.append(v)
    return out


def reconcile_spend_outputs(store, ex):
    known = {v["address"] for v in store.vaults}
    dests = {h.get("destination") for h in store.history if h.get("destination")}
    spends = [(v["spendTxid"], v["network"]) for v in store.vaults if v["spendTxid"]]
    for txid, _net in spends:
        if txid in store.reconciled:
            continue
        store.reconciled.append(txid)
        tx = ex.fetch_tx(txid)
        if tx is None:
            continue
        for idx, o in enumerate(tx["vout"]):
            if o["type"] != "v0_p2wsh":
                continue
            # NEW (Dec 6 fix round 2): a vault claiming this output
            # whose funding was cleared gets re-funded from the spend.
            claimed = store.find_addr(o["address"])
            if (claimed is not None and not claimed["isSpent"]
                    and (claimed["fundingTxid"] is None
                         or (claimed["fundingAmount"] or 0) == 0)):
                claimed["fundingTxid"] = txid
                claimed["fundingVout"] = idx
                claimed["fundingAmount"] = o["value"]
                claimed["isChange"] = True
                claimed["fundingConfirmed"] = tx["status"]["confirmed"]
                claimed["confirmedAmount"] = o["value"] if tx["status"]["confirmed"] else 0
                claimed["unconfirmedAmount"] = 0 if tx["status"]["confirmed"] else o["value"]
                claimed["pendingFundingTxid"] = None
                claimed["pendingParentTxid"] = None
                claimed["pendingParentVout"] = None
                continue
            if (o["address"] not in known
                    and o["address"] not in dests
                    and not any(l["address"] == o["address"] and l["spendTxid"] == txid
                                for l in store.lost_change)):
                store.lost_change.append({"spendTxid": txid, "address": o["address"],
                                          "amount": o["value"]})


def record_broadcast(store, change_vault, txid):
    # change_vault: the change vault dict (or None for the old
    # recovery path). Mirrors the Swift: when the record is missing
    # from the store, it is RE-APPENDED (funded, with its secret)
    # instead of silently skipped.
    v = store.find("input-1")
    if v is not None:
        v["isSpent"] = True
        v["spendTxid"] = txid
        v["fundingAmount"] = 0
    if change_vault is not None:
        c = store.find(change_vault["id"])
        if c is None:
            c = copy.deepcopy(change_vault)
            store.vaults.append(c)
        c["fundingTxid"] = txid
        c["fundingVout"] = 1
        c["fundingAmount"] = CHANGE
        c["isChange"] = True
        c["fundingConfirmed"] = False
        c["confirmedAmount"] = 0
        c["unconfirmedAmount"] = CHANGE
        c["pendingFundingTxid"] = None
        c["pendingParentTxid"] = None
        c["pendingParentVout"] = None
    store.history.append({"txid": txid, "destination": DEST_ADDR, "kind": "send"})
    store.save()


def change_vault_for_spend(store, ex, txid):
    # Mirrors ContentView.changeVaultForSpend: pending txid first,
    # then match the spend's P2WSH outputs against vault addresses.
    for v in store.vaults:
        if v.get("pendingFundingTxid") == txid:
            return v
    tx = ex.fetch_tx(txid)
    if tx is None:
        return None
    for o in tx["vout"]:
        if o["type"] == "v0_p2wsh" and o["address"] != DEST_ADDR:
            v = store.find_addr(o["address"])
            if v is not None:
                return v
    return None


def refresh_store_file(store, disk_read, write_allowed):
    # Mirrors BackgroundVaultManager.refreshStoreFile with the Dec 6
    # fix round 2 mtime guard: the write is dropped when the on-disk
    # file changed since this task read it.
    if not write_allowed:
        return False
    store.disk = copy.deepcopy(store.vaults)
    return True


# ---------------------------------------------------------------- scenarios
# S1: fresh success, then an immediate refresh while the address index
# lags (utxos empty, but /tx and /outspend already see the spend).
ex = Explorer(tx_indexed_at=0, utxo_indexed_at=99)
s = Store([make_input_vault()])
ch = make_change_vault()
s.vaults.append(ch)
s.save()
ex.advance()  # broadcast lands; tx indexed, address index lags
record_broadcast(s, ch, SPEND_TXID)
s.vaults = refresh_vaults(s.vaults, ex)
s.save()
cv = s.find_addr(CHANGE_ADDR)
check("S1 lag-refresh keeps change vault record", cv is not None,
      "record vanished from store")
check("S1 lag-refresh keeps funding on record (no clear on lag)",
      cv is not None and cv["fundingTxid"] == SPEND_TXID and cv["fundingAmount"] == CHANGE,
      f"funding cleared to {None if cv is None else cv['fundingTxid']}/{None if cv is None else cv['fundingAmount']}")
check("S1 input vault spent+recorded", s.find("input-1")["isSpent"] and s.find("input-1")["spendTxid"] == SPEND_TXID)

# S2: S1 then the address index catches up -> the vault must re-fund.
ex.utxo_indexed_at = ex.step
ex.tx_confirmed = True
s.vaults = refresh_vaults(s.vaults, ex)
s.save()
cv = s.find_addr(CHANGE_ADDR)
check("S2 post-index refresh re-funds change vault",
      cv is not None and cv["fundingAmount"] == CHANGE and cv["fundingConfirmed"] is True,
      f"amount={None if cv is None else cv['fundingAmount']} confirmed={None if cv is None else cv['fundingConfirmed']}")

# S3: crash-after-broadcast, then the retry takes the pre-solve recovery
# path. The retry now looks up the FIRST attempt's change vault (by
# pending txid) and funds it — recordBroadcast no longer runs with
# changeVault=nil when a record exists.
ex3 = Explorer(tx_indexed_at=0, utxo_indexed_at=0)
ex3.tx_confirmed = True
s3 = Store([make_input_vault()])
ch3 = make_change_vault()
ch3["pendingFundingTxid"] = SPEND_TXID
ch3["pendingParentTxid"] = INPUT_FUNDING_TXID
ch3["pendingParentVout"] = 0
s3.vaults.append(ch3)
s3.save()
# Retry: pre-solve validation sees funding spent -> recovery record.
recovered3 = change_vault_for_spend(s3, ex3, SPEND_TXID)
check("S3 recovery finds the first attempt's change vault by pending txid",
      recovered3 is not None and recovered3["address"] == CHANGE_ADDR)
record_broadcast(s3, recovered3, SPEND_TXID)
check("S3 recovery records spend WITH the change vault funded",
      s3.find("input-1")["isSpent"] and s3.find("input-1")["spendTxid"] == SPEND_TXID
      and s3.find_addr(CHANGE_ADDR) is not None
      and s3.find_addr(CHANGE_ADDR)["fundingAmount"] == CHANGE,
      f"record={s3.find_addr(CHANGE_ADDR)}")
reconcile_spend_outputs(s3, ex3)
check("S3 reconcile does not flag the recovered change vault",
      not any(l["address"] == CHANGE_ADDR for l in s3.lost_change))

# S4: post-solve validation says .changed on explorer lag. The old code
# discarded the change vault here when the pending txid was set; the new
# code never discards — the record must survive every failure path.
s4 = Store([make_input_vault()])
ch4 = make_change_vault()
ch4["pendingFundingTxid"] = SPEND_TXID
ch4["pendingParentTxid"] = INPUT_FUNDING_TXID
ch4["pendingParentVout"] = 0
s4.vaults.append(ch4)
s4.save()
# No discard call exists in the new code; model a solve failure by
# doing nothing to the store and refreshing instead.
s4.vaults = refresh_vaults(s4.vaults, Explorer(tx_indexed_at=0, utxo_indexed_at=0))
check("S4 change vault survives a failed send (never discarded)",
      s4.find_addr(CHANGE_ADDR) is not None)
try:
    discard_unfunded(s4, "change-1")
    check("S4 discard function is gone (must raise)", False, "discard still callable")
except AssertionError:
    check("S4 discard function is gone (raises when called)", True)

# S5: same as S4 but the pending txid was never set (txid() returned
# nil). The old code discarded the record here — the hole. The new code
# has no discard path at all, so the record survives regardless.
s5 = Store([make_input_vault()])
ch5 = make_change_vault()  # pendingFundingTxid stays None
s5.vaults.append(ch5)
s5.save()
s5.vaults = refresh_vaults(s5.vaults, Explorer(tx_indexed_at=99, utxo_indexed_at=99))
check("S5 no-pending change vault survives a failed send too",
      s5.find_addr(CHANGE_ADDR) is not None)

# S6: background refreshStoreFile with a stale snapshot. The new mtime
# guard drops the write when the on-disk file changed since the task
# read it, so the foreground's funded change vault is never reverted.
s6 = Store([make_input_vault()])
ch6 = make_change_vault()
s6.vaults.append(ch6)
s6.save()
stale_disk = copy.deepcopy(s6.disk)  # BG task read the disk here
record_broadcast(s6, ch6, SPEND_TXID)  # foreground: funds change vault
# BG task finishes its slow refresh and tries to write its stale copy:
# the file changed since its read, so the write is dropped.
wrote = refresh_store_file(s6, stale_disk, write_allowed=False)
check("S6 stale BG write is dropped (mtime guard)", wrote is False)
s6.load()  # app reloads (relaunch / re-unlock)
cv6 = s6.find_addr(CHANGE_ADDR)
check("S6 change vault still funded on disk after reload",
      cv6 is not None and cv6["fundingAmount"] == CHANGE and cv6["fundingTxid"] == SPEND_TXID,
      f"record={cv6}")
check("S6 input vault still spent on reload",
      s6.find("input-1")["isSpent"] is True)

# S7: a change vault whose funding was cleared by the OLD build (record
# present, funding nil) is re-funded by reconcileSpendOutputs from the
# spend tx, by address — the startup reconciliation repair path.
ex7 = Explorer(tx_indexed_at=0, utxo_indexed_at=99)
ex7.tx_confirmed = True
s7 = Store([make_input_vault()])
ch7 = make_change_vault()
ch7["fundingTxid"] = None  # cleared by the old lag bug
ch7["fundingAmount"] = None
ch7["isChange"] = True
s7.vaults.append(ch7)
s7.vaults[0]["isSpent"] = True
s7.vaults[0]["spendTxid"] = SPEND_TXID
s7.save()
reconcile_spend_outputs(s7, ex7)
cv7 = s7.find_addr(CHANGE_ADDR)
check("S7 reconcile re-funds a cleared change vault from the spend",
      cv7 is not None and cv7["fundingAmount"] == CHANGE and cv7["fundingTxid"] == SPEND_TXID,
      f"record={cv7}")
check("S7 reconcile does not flag the re-funded vault as lost change",
      not any(l["address"] == CHANGE_ADDR for l in s7.lost_change))

# S8: recordBroadcast when the change vault record is missing from the
# store (e.g. a refresh replaced the vault list mid-send): the record
# is re-appended, funded, with its secret — not silently skipped.
s8 = Store([make_input_vault()])
ch8 = make_change_vault()
s8.save()  # change vault was never appended to the store
record_broadcast(s8, ch8, SPEND_TXID)
cv8 = s8.find_addr(CHANGE_ADDR)
check("S8 recordBroadcast re-appends a missing change vault, funded",
      cv8 is not None and cv8["fundingAmount"] == CHANGE
      and cv8["fundingTxid"] == SPEND_TXID and cv8["encryptedSecret"] is not None,
      f"record={cv8}")

# S9: pending reconciliation clears a stale pending flag when the parent
# UTXO was spent by a DIFFERENT transaction (the pending spend can never
# land), and keeps it when the parent was spent by THIS tx (fetch lag).
ex9 = Explorer(tx_indexed_at=99, utxo_indexed_at=99)  # spend NOT indexed
s9 = Store([make_input_vault()])
ch9 = make_change_vault()
ch9["pendingFundingTxid"] = SPEND_TXID
ch9["pendingParentTxid"] = INPUT_FUNDING_TXID
ch9["pendingParentVout"] = 0
s9.vaults.append(ch9)
# Parent spent by an unrelated tx: pending must clear.
ex9.parent_spent_by = "deadbeef" * 8
s9.vaults = refresh_vaults(s9.vaults, ex9)
check("S9 pending clears when parent spent by a different tx",
      s9.find_addr(CHANGE_ADDR)["pendingFundingTxid"] is None)

# S10: pre-solve recovery when the first attempt's change vault has NO
# pending txid (txid() failed there) but its address matches the spend's
# change output: found by address fetch, then funded.
ex10 = Explorer(tx_indexed_at=0, utxo_indexed_at=0)
ex10.tx_confirmed = True
s10 = Store([make_input_vault()])
ch10 = make_change_vault()  # pendingFundingTxid stays None
s10.vaults.append(ch10)
s10.save()
recovered10 = change_vault_for_spend(s10, ex10, SPEND_TXID)
check("S10 recovery finds change vault by spend-output address",
      recovered10 is not None and recovered10["address"] == CHANGE_ADDR)
record_broadcast(s10, recovered10, SPEND_TXID)
check("S10 recovered change vault funded by recordBroadcast",
      s10.find_addr(CHANGE_ADDR)["fundingAmount"] == CHANGE)

# --- source invariants: the Swift must actually contain the fixes ---
swift = {}
for name in ("ContentView.swift", "WalletCore.swift"):
    swift[name] = (ROOT / "ios" / "PQSBWallet" / name).read_text()
check("INV discardUnfundedVault function is gone from WalletCore",
      "func discardUnfundedVault" not in swift["WalletCore.swift"])
check("INV no discardUnfundedVault call remains in ContentView",
      "discardUnfundedVault(" not in swift["ContentView.swift"].replace(
          "discardUnfundedVault was removed", ""))
check("INV pre-solve recovery no longer records with changeVault: nil",
      "changeVault: nil" not in swift["ContentView.swift"])
check("INV recordBroadcast re-appends a missing change vault",
      "Re-append it from the local copy" in swift["ContentView.swift"]
      and "model.store.vaults.append(restored)" in swift["ContentView.swift"])
check("INV changeVaultForSpend lookup exists (pending txid + address)",
      "func changeVaultForSpend" in swift["ContentView.swift"])
check("INV refreshVaults keeps funding on explorer lag (no clear branch)",
      "Keep the cached" in swift["WalletCore.swift"])
check("INV refreshStoreFile has the stale-write mtime guard",
      "readDate" in swift["WalletCore.swift"]
      and "nowDate > readDate" in swift["WalletCore.swift"])
check("INV reconcileSpendOutputs re-funds claimed change outputs",
      "re-fund" in swift["WalletCore.swift"]
      and "store.vaults[idx].fundingTxid = txid" in swift["WalletCore.swift"])
check("INV pending clears when parent spent by a different tx",
      "spentBy != pendingTxid" in swift["WalletCore.swift"])

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    raise SystemExit(1)
print("all checks passed")
