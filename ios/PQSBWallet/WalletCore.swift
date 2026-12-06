import Foundation
import CryptoKit
import CommonCrypto
import LocalAuthentication
import Security
import BackgroundTasks

// MARK: - Key derivation and encryption
//
// The vault store is PBKDF2-HMAC-SHA256 (600,000 iterations, per-vault
// salt) + AES-GCM (CryptoKit). This replaces the PC/web wallet's
// PBKDF2 + HMAC stream cipher, which was flagged as not-AES-GCM and not for
// production use. The password is never stored. Losing the password means
// the funds are locked forever — the app says so on the lock screen and in
// Settings, because there is no recovery path by design.

enum WalletCrypto {
    static let pbkdf2Iterations = 600_000
    static let keyLength = 32

    static func deriveKey(password: String, salt: Data) -> Data? {
        var derived = Data(count: keyLength)
        let rc = derived.withUnsafeMutableBytes { derivedPtr in
            salt.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    password, password.utf8.count,
                    saltPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(pbkdf2Iterations),
                    derivedPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), keyLength)
            }
        }
        return rc == kCCSuccess ? derived : nil
    }

    static func randomBytes(_ count: Int) -> Data {
        var data = Data(count: count)
        _ = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        return data
    }

    static func encrypt(_ plaintext: Data, key: Data) throws -> Data {
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key))
        return sealed.combined!
    }

    static func decrypt(_ combined: Data, key: Data) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: combined)
        return try AES.GCM.open(box, using: SymmetricKey(data: key))
    }
}

// MARK: - Keychain (Face ID unlock)
//
// After the first password unlock the user can opt into Face ID unlock.
// That stores the password-derived key itself in the Keychain, protected by
// biometrics (biometryCurrentSet) and this-device-only. The password stays
// the fallback: if Face ID is unavailable, changed, or the Keychain item is
// gone, the password unlocks the wallet again. The Keychain never holds a
// vault secret directly — only the derived key that decrypts them.

enum Keychain {
    static let account = "com.pqsb.litecoin.wallet.derived-key"

    static func saveDerivedKey(_ key: Data) -> Bool {
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet, nil) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecAttrAccessControl as String: access,
            kSecValueData as String: key,
        ]
        SecItemDelete(query as CFDictionary)
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    /// Load the derived key using a context that ALREADY passed a
    /// biometric evaluation (see unlockWithFaceID). The Keychain item
    /// is protected by a biometry access control, so without
    /// `kSecUseAuthenticationUISkip` this read would show a SECOND
    /// Face ID sheet on top of the one evaluatePolicy just showed —
    /// one tap, two prompts, and after a failure the user tapping
    /// again got the pair again: the "Face ID spams" bug Ash hit.
    /// The caller does the single biometric check; this read must
    /// never prompt on its own.
    static func loadDerivedKey(context: LAContext) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context,
            kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    /// Whether a Face ID derived key exists. NEVER prompts: the query
    /// skips the authentication UI, so it is safe to call from anywhere
    /// — but callers must still not call it from a view body (see
    /// WalletModel.faceIDAvailable): the result is cached on the model
    /// and refreshed only on lock-screen appear / after enabling Face
    /// ID. The old LockView called this inline in its body, so every
    /// SwiftUI re-render — including every keystroke in the password
    /// field — ran SecItemCopyMatching on the biometry-protected item
    /// and showed a Face ID prompt. That is the "every char triggers
    /// it" bug, and the stray prompts also consumed/interfered with
    /// the biometric context before a real unlock attempt ran, which
    /// is why Face ID login itself kept failing.
    /// With the UI skipped, a biometry item answers
    /// errSecInteractionNotAllowed when it exists (it needs interaction
    /// to return anything) — that status means "exists", not "absent".
    static func hasDerivedKey() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: false,
            kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    static func deleteDerivedKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - Thin wrappers over the C core

enum PQSBC {
    static let jobStart: UInt32 = 500_000_000
    static let jobCount: UInt64 = 1 << 29
    static let fee: Int64 = 2_000
    /// Real level-80 limits (qsb2/p2wsh_pins.py LEVELS[80]). Every new
    /// vault uses these. See pqsb_wallet.h for why limits are per-vault.
    static let limitsReal: [Int] = [56, 59, 59, 59, 59, 59, 59, 59, 59]
    /// Legacy TEST limits (all 59). Every vault made before the
    /// 2026-12-06 fix uses these; see Vault.effectiveLimits.
    static let limitsLegacy: [Int] = [59, 59, 59, 59, 59, 59, 59, 59, 59]
    /// The fee gate, in Swift as well as in the C core: a spend costs
    /// exactly 2,000 litoshis. Anything else is refused before a job
    /// is built or a signature attempted.
    static func feeOK(funding: Int64, dest: Int64, change: Int64) -> Bool {
        dest > 0 && change >= 0 && funding - dest - change == fee
    }

    /// Generate a fresh level-80 vault (real limits). Returns
    /// (address, secret blob, limits used).
    static func newLock(network: PQSBNetwork) -> (address: String, secret: Data, limits: [Int])? {
        var addressBuf = [CChar](repeating: 0, count: 128)
        var secret = Data(count: Int(PQSB_WALLET_SECRET_LEN))
        var secretLen = 0
        var cLimits = limitsReal.map { Int32($0) }
        let rc = secret.withUnsafeMutableBytes { secretPtr in
            network.cName.withCString { netPtr in
                cLimits.withUnsafeBufferPointer { limPtr in
                    pqsb_wallet_new_lock_limits(&addressBuf, addressBuf.count,
                                         secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                         &secretLen, netPtr, limPtr.baseAddress)
                }
            }
        }
        guard rc == 0, secretLen == Int(PQSB_WALLET_SECRET_LEN) else { return nil }
        return (String(cString: addressBuf), secret, limitsReal)
    }

    /// Rebuild a lock's address from its secret, under the given limits.
    /// Callers MUST pass the vault's effectiveLimits — the plain
    /// real-limits default would give a different address for a legacy
    /// vault.
    static func address(for secret: Data, network: PQSBNetwork, limits: [Int]) -> String? {
        var addressBuf = [CChar](repeating: 0, count: 128)
        var cLimits = limits.map { Int32($0) }
        let rc = secret.withUnsafeBytes { secretPtr in
            network.cName.withCString { netPtr in
                cLimits.withUnsafeBufferPointer { limPtr in
                    pqsb_wallet_lock_address_limits(secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                             secret.count, &addressBuf, addressBuf.count, netPtr, limPtr.baseAddress)
                }
            }
        }
        guard rc == 0 else { return nil }
        return String(cString: addressBuf)
    }

    /// Build the solver job for a spend template. `fundingTxid` is display order.
    /// `limits` is the vault's effectiveLimits. The fee must be exactly
    /// 2,000 litoshis (checked here and again in the C core).
    static func buildJob(secret: Data, fundingTxid: Data, fundingVout: UInt32, fundingAmount: Int64,
                         destScript: Data, destAmount: Int64,
                         changeScript: Data?, changeAmount: Int64,
                         sequence: UInt32, limits: [Int]) -> Data? {
        guard feeOK(funding: fundingAmount, dest: destAmount, change: changeAmount) else { return nil }
        var job = Data(count: 16384)
        var jobLen = 0
        let jobCap = job.count // read before withUnsafeMutableBytes: Swift forbids touching `job` inside it
        var cLimits = limits.map { Int32($0) }
        let rc = secret.withUnsafeBytes { secretPtr in
            fundingTxid.withUnsafeBytes { txidPtr in
                destScript.withUnsafeBytes { destPtr in
                    job.withUnsafeMutableBytes { jobPtr in
                        cLimits.withUnsafeBufferPointer { limPtr in
                            if let changeScript {
                                return changeScript.withUnsafeBytes { changePtr in
                                    pqsb_wallet_build_job_limits(
                                        secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                        txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                        destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                        changePtr.baseAddress!.assumingMemoryBound(to: UInt8.self), changeScript.count, changeAmount,
                                        sequence, jobStart, jobCount,
                                        jobPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), jobCap, &jobLen,
                                        limPtr.baseAddress)
                                }
                            } else {
                                return pqsb_wallet_build_job_limits(
                                    secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                    txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                    destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                    nil, 0, 0,
                                    sequence, jobStart, jobCount,
                                    jobPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), jobCap, &jobLen,
                                    limPtr.baseAddress)
                            }
                        }
                    }
                }
            }
        }
        guard rc == 0, jobLen > 0 else { return nil }
        return job.prefix(jobLen)
    }

    /// ScriptPubKey for an address (bech32 or base58), or nil if invalid.
    static func script(for address: String, network: PQSBNetwork) -> Data? {
        var script = [UInt8](repeating: 0, count: 64)
        var len = 0
        let rc = address.withCString { addrPtr in
            network.cName.withCString { netPtr in
                pqsb_script_of_address(addrPtr, netPtr, &script, &len)
            }
        }
        guard rc != 0, len > 0 else { return nil }
        return Data(script.prefix(len))
    }

    /// Sign a spend at the solved locktime. Returns the raw transaction bytes.
    /// Returns nil if there is no solution at this locktime or the witness
    /// fails the C model — it never returns a bad transaction.
    /// Use signSpendDetailed when the caller needs to know WHY signing
    /// failed (see below).
    static func signSpend(secret: Data, fundingTxid: Data, fundingVout: UInt32, fundingAmount: Int64,
                          destScript: Data, destAmount: Int64,
                          changeScript: Data?, changeAmount: Int64,
                          sequence: UInt32, locktime: UInt32, limits: [Int]) -> Data? {
        signSpendDetailed(secret: secret, fundingTxid: fundingTxid, fundingVout: fundingVout,
                          fundingAmount: fundingAmount, destScript: destScript, destAmount: destAmount,
                          changeScript: changeScript, changeAmount: changeAmount,
                          sequence: sequence, locktime: locktime, limits: limits).raw
    }

    /// Sign a spend, returning the C return code as well as the raw tx:
    /// 0 = signed, -1 = bad arguments (including a fee other than
    /// 2,000), -2 = no solution exists at this locktime (the solver's
    /// HIT did not pass try_tx — pins unmet or arrangements over the
    /// cutoff), -3 = the built witness failed the C model. Only -2
    /// means "skip this HIT and keep searching"; -1 and -3 mean the
    /// spend template itself is wrong and resuming will not help.
    /// `limits` is the vault's effectiveLimits. See SignOutcome in
    /// SolveEngine.swift.
    static func signSpendDetailed(secret: Data, fundingTxid: Data, fundingVout: UInt32, fundingAmount: Int64,
                          destScript: Data, destAmount: Int64,
                          changeScript: Data?, changeAmount: Int64,
                          sequence: UInt32, locktime: UInt32, limits: [Int]) -> (raw: Data?, rc: Int32) {
        guard feeOK(funding: fundingAmount, dest: destAmount, change: changeAmount) else { return (nil, -1) }
        var raw = Data(count: 8192)
        var rawLen = 0
        let rawCap = raw.count // read before withUnsafeMutableBytes: Swift forbids touching `raw` inside it
        var cLimits = limits.map { Int32($0) }
        let rc = secret.withUnsafeBytes { secretPtr in
            fundingTxid.withUnsafeBytes { txidPtr in
                destScript.withUnsafeBytes { destPtr in
                    raw.withUnsafeMutableBytes { rawPtr in
                        cLimits.withUnsafeBufferPointer { limPtr in
                            if let changeScript {
                                return changeScript.withUnsafeBytes { changePtr in
                                    pqsb_wallet_sign_spend_limits(
                                        secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                        txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                        destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                        changePtr.baseAddress!.assumingMemoryBound(to: UInt8.self), changeScript.count, changeAmount,
                                        sequence, locktime,
                                        rawPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), rawCap, &rawLen,
                                        limPtr.baseAddress)
                                }
                            } else {
                                return pqsb_wallet_sign_spend_limits(
                                    secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                    txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                    destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                    nil, 0, 0,
                                    sequence, locktime,
                                    rawPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), rawCap, &rawLen,
                                    limPtr.baseAddress)
                            }
                        }
                    }
                }
            }
        }
        guard rc == 0, rawLen > 0 else { return (nil, rc) }
        return (raw.prefix(rawLen), rc)
    }
}

// MARK: - Background vault management
//
// Auto vault management is READ-ONLY with respect to the chain: it
// checks each vault's UTXO status against the public explorer, retires
// spent vaults, detects incoming funds, and updates balances. It never
// spends, sweeps, or broadcasts anything — a send only ever happens
// when Ash taps Send. It also needs NO password or session key: vault
// addresses are plaintext in the store file, and the secrets stay
// AES-GCM encrypted the whole time, so a background task can refresh
// balances while the wallet is locked. The only write it does is the
// store file itself (funding/spent/status fields).
//
// Runs in three places: BGAppRefreshTask (frequent, short), BGProcessingTask
// (deferred, longer), and on every app foreground — plus manual pull-to-
// refresh. iOS decides when background tasks actually run; there is no
// guarantee of a schedule, so foreground refresh is the reliable one
// and the Balance tab always shows the last refresh time.

enum BackgroundVaultManager {
    static var storeURL: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("pqsb-wallet-store.json")
    }

    /// Refresh the store file on disk without unlocking. Returns false
    /// if there is no store yet or it cannot be read.
    static func refreshStoreFile() async -> Bool {
        guard let data = try? Data(contentsOf: storeURL),
              var store = try? JSONDecoder().decode(WalletStore.self, from: data) else { return false }
        store.vaults = await refreshVaults(store.vaults)
        store.lastBackgroundRefreshAt = Date()
        guard let out = try? JSONEncoder().encode(store) else { return false }
        try? out.write(to: storeURL, options: [.atomic])
        return true
    }
    /// The vault-state rules, shared by the background task and the
    /// foreground model. Pure over the vault list + explorer reads:
    /// - ONE vault = ONE UTXO. A vault's fundingAmount is the value of
    ///   the single UTXO it will spend (fundingTxid/fundingVout), never
    ///   the sum of every UTXO at the address. Summing was the bug
    ///   behind the Dec 5 failed send: an address holding two UTXOs
    ///   (5,010,000 + 1,072,000 litoshis) was recorded as one vault
    ///   holding 6,082,000, the spend was built for 6,080,000 of
    ///   outputs against the single 5,010,000 input, and both
    ///   broadcast routes rejected it with bad-txns-in-belowout.
    ///   If an address holds several UTXOs, each extra one becomes a
    ///   sibling vault record (same address and encrypted secret, new
    ///   id, its own funding UTXO), so every UTXO stays spendable on
    ///   its own and no record ever claims more than its one UTXO.
    /// - Unspent vault with UTXO(s): keep the UTXO this record already
    ///   tracks if it is still there, otherwise take the largest;
    ///   confirmed / unconfirmed split comes from that one UTXO's
    ///   `status.confirmed` (a mempool spend's change is pending, not
    ///   confirmed, until a block includes it). If the tracked UTXO
    ///   is gone but other UTXOs remain, it was spent: retire this
    ///   record and make siblings for the UTXOs that are there.
    /// - Unspent vault with no UTXO and a known funding UTXO: ask the
    ///   explorer whether that UTXO was spent (`/tx/{txid}/outspend/
    ///   {vout}`). If spent, retire the vault (never reuse) and record
    ///   the spend txid. If not spent, the vault is simply unfunded
    ///   (funding never arrived, or the explorer is stale).
    /// - Spent vault with UTXO(s): coins arrived after retirement.
    ///   Record them in `retiredIncomingAmount` and surface them in
    ///   the UI — never count them in the balance, never hide them.
    /// - On any explorer error, leave that vault exactly as cached.
    static func refreshVaults(_ vaults: [Vault]) async -> [Vault] {
        // (address|txid|vout) already claimed by an unspent record, so
        // sibling creation never duplicates a UTXO across refreshes.
        var claimed: Set<String> = []
        for v in vaults where !v.isSpent {
            if let txid = v.fundingTxid, let vout = v.fundingVout {
                claimed.insert("\(v.address)|\(txid)|\(vout)")
            }
        }

        func key(_ address: String, _ utxo: ExplorerAPI.UTXO) -> String {
            "\(address)|\(utxo.txid)|\(utxo.vout)"
        }

        func sibling(of vault: Vault, utxo: ExplorerAPI.UTXO) -> Vault {
            var s = vault
            s.id = UUID()
            // A sibling is a live, unspent UTXO — even when it is created
            // while retiring the record whose tracked UTXO was spent.
            s.isSpent = false
            s.fundingTxid = utxo.txid
            s.fundingVout = utxo.vout
            s.fundingAmount = utxo.value
            let confirmed = utxo.status?.confirmed == true
            s.confirmedAmount = confirmed ? utxo.value : 0
            s.unconfirmedAmount = confirmed ? 0 : utxo.value
            s.fundingConfirmed = confirmed
            s.spendTxid = nil
            s.retiredIncomingAmount = nil
            s.isChange = false
            s.lastCheckedAt = Date()
            return s
        }

        var out: [Vault] = []
        // UTXOs already tracked by a LIVE vault (any vault in the list
        // that is unspent and has a funding UTXO). A retired vault's
        // incoming-funds total must count ONLY UTXOs no live vault
        // tracks: siblings share the retired vault's address, and
        // summing all UTXOs at that address double-counts the
        // siblings' funds as "retired incoming" (2026-12-06 fix).
        // Precomputed from the whole list before the loop, so the
        // result does not depend on refresh order.
        let liveClaimed: Set<String> = Set(vaults.compactMap { v -> String? in
            guard !v.isSpent, let txid = v.fundingTxid, let vout = v.fundingVout else { return nil }
            return "\(v.address)|\(txid)|\(vout)"
        })
        for vault in vaults {
            var v = vault
            // Reconcile a pending change vault (see Vault
            // .pendingFundingTxid): a spend whose txid was recorded
            // before broadcast. If the transaction exists on-chain,
            // fund this vault from the output that pays its address
            // (matched by address, never by a hardcoded vout — the
            // old recordBroadcast assumed vout 1). If the explorer
            // has no such transaction AND the parent UTXO is still
            // unspent, the spend definitively never went out and the
            // pending flag is cleared — the vault becomes a plain
            // unfunded vault again. A 404 alone never clears it:
            // the explorer can lag the mempool by minutes, and
            // clearing on a lag is exactly how the Dec 6 change
            // vault (44,985,470 litoshis) was lost.
            if !v.isSpent, let pendingTxid = v.pendingFundingTxid, v.fundingTxid == nil {
                do {
                    if let tx = try await ExplorerAPI.fetchTx(txid: pendingTxid, network: v.network) {
                        if let match = tx.vout.enumerated().first(where: { $0.element.scriptpubkey_address == v.address }),
                           let value = match.element.value {
                            v.fundingTxid = pendingTxid
                            v.fundingVout = match.offset
                            v.fundingAmount = value
                            v.isChange = true
                            let confirmed = tx.status?.confirmed == true
                            v.fundingConfirmed = confirmed
                            v.confirmedAmount = confirmed ? value : 0
                            v.unconfirmedAmount = confirmed ? 0 : value
                            v.pendingFundingTxid = nil
                            v.pendingParentTxid = nil
                            v.pendingParentVout = nil
                        }
                    } else if let parentTxid = v.pendingParentTxid, let parentVout = v.pendingParentVout {
                        let parent = try? await ExplorerAPI.outspend(txid: parentTxid, vout: parentVout, network: v.network)
                        if parent?.spent == false {
                            v.pendingFundingTxid = nil
                            v.pendingParentTxid = nil
                            v.pendingParentVout = nil
                        }
                    }
                } catch {
                    // Explorer unreachable: leave the pending flag
                    // exactly as it is; the next refresh retries.
                }
            }
            do {
                let utxos = try await ExplorerAPI.utxos(address: v.address, network: v.network)
                if v.isSpent {
                    let incoming = utxos.filter { !liveClaimed.contains("\(v.address)|\($0.txid)|\($0.vout)") }
                    let confirmed = incoming.filter { $0.status?.confirmed == true }.reduce(0) { $0 + $1.value }
                    let unconfirmed = incoming.filter { $0.status?.confirmed != true }.reduce(0) { $0 + $1.value }
                    v.retiredIncomingAmount = (confirmed + unconfirmed) > 0 ? (confirmed + unconfirmed) : nil
                } else if !utxos.isEmpty {
                    // The UTXO this record already tracks, if still there.
                    let tracked: ExplorerAPI.UTXO? = {
                        guard let txid = v.fundingTxid, let vout = v.fundingVout else { return nil }
                        return utxos.first { $0.txid == txid && $0.vout == vout }
                    }()
                    if let tracked {
                        v.fundingTxid = tracked.txid
                        v.fundingVout = tracked.vout
                        v.fundingAmount = tracked.value
                        let confirmed = tracked.status?.confirmed == true
                        v.confirmedAmount = confirmed ? tracked.value : 0
                        v.unconfirmedAmount = confirmed ? 0 : tracked.value
                        v.fundingConfirmed = confirmed
                        v.retiredIncomingAmount = nil
                        claimed.insert(key(v.address, tracked))
                        for u in utxos where !(u.txid == tracked.txid && u.vout == tracked.vout) {
                            guard !claimed.contains(key(v.address, u)) else { continue }
                            claimed.insert(key(v.address, u))
                            out.append(sibling(of: v, utxo: u))
                        }
                    } else if v.fundingTxid != nil {
                        // Tracked UTXO is not in the address's UTXO
                        // list but the address still has UTXOs. The old
                        // code retired the record unconditionally here —
                        // but a UTXO can be missing from one explorer
                        // response while the vault is still unspent
                        // (lag, pagination, a stale cache). Retire ONLY
                        // when the outspend check proves it was spent;
                        // when it was not spent, keep the cached funding
                        // values and just add siblings for the extra
                        // UTXOs. Retiring on a missing list entry mangled
                        // live vaults into spent records with siblings.
                        let spent = try? await ExplorerAPI.outspend(txid: v.fundingTxid!, vout: v.fundingVout!, network: v.network)
                        if spent?.spent == true {
                            v.isSpent = true
                            v.spendTxid = spent?.txid ?? v.spendTxid
                            v.fundingAmount = 0
                            v.confirmedAmount = 0
                            v.unconfirmedAmount = 0
                            v.fundingConfirmed = false
                        }
                        for u in utxos {
                            guard !claimed.contains(key(v.address, u)) else { continue }
                            claimed.insert(key(v.address, u))
                            out.append(sibling(of: v, utxo: u))
                        }
                    } else {
                        // Newly funded vault: the largest UTXO is this
                        // record's funding; the rest become siblings.
                        let largest = utxos.max(by: { $0.value < $1.value })!
                        v.fundingTxid = largest.txid
                        v.fundingVout = largest.vout
                        v.fundingAmount = largest.value
                        let confirmed = largest.status?.confirmed == true
                        v.confirmedAmount = confirmed ? largest.value : 0
                        v.unconfirmedAmount = confirmed ? 0 : largest.value
                        v.fundingConfirmed = confirmed
                        v.retiredIncomingAmount = nil
                        claimed.insert(key(v.address, largest))
                        for u in utxos where !(u.txid == largest.txid && u.vout == largest.vout) {
                            guard !claimed.contains(key(v.address, u)) else { continue }
                            claimed.insert(key(v.address, u))
                            out.append(sibling(of: v, utxo: u))
                        }
                    }
                } else if let fundingTxid = v.fundingTxid, let fundingVout = v.fundingVout {
                    let spent = try await ExplorerAPI.outspend(txid: fundingTxid, vout: fundingVout, network: v.network)
                    if spent.spent {
                        v.isSpent = true
                        v.spendTxid = spent.txid
                        v.fundingAmount = 0
                        v.confirmedAmount = 0
                        v.unconfirmedAmount = 0
                        v.fundingConfirmed = false
                    } else {
                        v.fundingTxid = nil
                        v.fundingVout = nil
                        v.fundingAmount = nil
                        v.confirmedAmount = nil
                        v.unconfirmedAmount = nil
                        v.fundingConfirmed = false
                    }
                } else {
                    v.fundingAmount = nil
                    v.confirmedAmount = nil
                    v.unconfirmedAmount = nil
                    v.fundingConfirmed = false
                }
                v.lastCheckedAt = Date()
            } catch {
                // Leave the cached state; the explorer is unreachable.
            }
            out.append(v)
        }
        return out
    }
}

enum BackgroundVaultScheduler {
    static let refreshID = "com.pqsb.litecoin.wallet.refresh"
    static let processingID = "com.pqsb.litecoin.wallet.processing"

    /// Register the background tasks. Call once, at app launch, before
    /// the app finishes launching — BGTaskScheduler requires it.
    /// Re-schedules after every run, so the next refresh is queued.
    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: refreshID, using: nil) { task in
            scheduleRefresh()
            Task {
                await BackgroundVaultManager.refreshStoreFile()
                (task as? BGAppRefreshTask)?.setTaskCompleted(success: true)
            }
            task.expirationHandler = { (task as? BGAppRefreshTask)?.setTaskCompleted(success: false) }
        }
        BGTaskScheduler.shared.register(forTaskWithIdentifier: processingID, using: nil) { task in
            scheduleProcessing()
            Task {
                await BackgroundVaultManager.refreshStoreFile()
                (task as? BGProcessingTask)?.setTaskCompleted(success: true)
            }
            task.expirationHandler = { (task as? BGProcessingTask)?.setTaskCompleted(success: false) }
        }
        scheduleRefresh()
        scheduleProcessing()
    }

    /// Frequent, short refresh (iOS grants ~30 s). Earliest in 15 min.
    static func scheduleRefresh() {
        let request = BGAppRefreshTaskRequest(identifier: refreshID)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    /// Deferred, longer refresh (iOS grants minutes). Earliest in 1 h.
    static func scheduleProcessing() {
        let request = BGProcessingTaskRequest(identifier: processingID)
        request.requiresNetworkConnectivity = true
        request.earliestBeginDate = Date(timeIntervalSinceNow: 60 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }
}

// MARK: - Multi-vault send planner
//
// A PQSB spend has ONE input, so one vault can only pay up to its own
// funding minus the 2,000-litoshi fee. A send larger than the biggest
// single vault is therefore split across several vaults, each spent by
// its own level-80 PQSB transaction (one solve, one broadcast, one
// fee per vault). This planner is pure: given an amount and the vault
// list it returns the split, or nil if the amount cannot be sent
// honestly. It is mirrored in ios/tests/test_multi_vault_send.py.
//
// Rules:
// - Vaults are used largest-first, so the fewest vaults are spent.
// - Each vault pays at most funding - fee; change = funding - dest - fee.
// - A change of 1..999 litoshis is dust: shrink this vault's portion
//   by s (its change grows to at least 1,000) and let a later vault
//   pay the extra s, with s chosen so the later portion is at least
//   1,000 too. If no later vault can cover it, the plan fails — the
//   user adjusts the amount by a few litoshis instead of the app
//   building a dusty transaction.
// - A destination portion under 1,000 is dust: fold it into the
//   previous vault's portion if that vault's change can absorb it,
//   otherwise the plan fails.
// - Every allocation satisfies dest + change + fee == funding, and
//   the destinations sum to exactly the requested amount.
// - One vault = one UTXO, always: a vault never claims more than its
//   single funding UTXO (the Dec 5 bug was summing UTXOs into one
//   vault and building outputs above the real input).

struct VaultAllocation {
    var vault: Vault
    var destAmount: Int64
    var changeAmount: Int64
}

enum MultiVaultPlanner {
    static let dustLimit: Int64 = 1_000

    static func plan(amount: Int64, vaults: [Vault]) -> [VaultAllocation]? {
        guard amount > 0 else { return nil }
        // Only CONFIRMED vaults are spendable: an unconfirmed funding
        // UTXO (a mempool spend's change, or an incoming payment not
        // yet in a block) may be replaced or dropped, so the planner
        // never builds a spend on it. Unconfirmed funds show as
        // pending on Home, never as available to send or MAX.
        let funded = vaults
            .filter { !$0.isSpent && $0.fundingConfirmed && ($0.fundingAmount ?? 0) > 0 }
            .sorted { ($0.fundingAmount ?? 0) > ($1.fundingAmount ?? 0) }
        var remaining = amount
        var allocs: [VaultAllocation] = []
        for (index, vault) in funded.enumerated() {
            if remaining <= 0 { break }
            let funding = vault.fundingAmount ?? 0
            let capacity = funding - PQSBC.fee
            if capacity <= 0 { continue }
            var take = min(remaining, capacity)
            var change = funding - take - PQSBC.fee
            if change > 0 && change < dustLimit {
                let remainingAfter = remaining - take
                let shift = max(dustLimit - change, dustLimit - remainingAfter)
                take -= shift
                change += shift
                if take < dustLimit { return nil }
                let laterSpare = funded.dropFirst(index + 1)
                    .reduce(Int64(0)) { $0 + max(0, ($1.fundingAmount ?? 0) - PQSBC.fee) }
                if laterSpare < remainingAfter + shift { return nil }
            }
            remaining -= take
            allocs.append(VaultAllocation(vault: vault, destAmount: take, changeAmount: change))
        }
        if remaining > 0 { return nil }
        // Fold a dust destination portion into the previous vault.
        if let last = allocs.last, last.destAmount < dustLimit {
            guard allocs.count >= 2 else { return nil }
            let small = allocs.removeLast()
            if allocs[allocs.count - 1].changeAmount < small.destAmount { return nil }
            allocs[allocs.count - 1].destAmount += small.destAmount
            allocs[allocs.count - 1].changeAmount -= small.destAmount
            let prevChange = allocs[allocs.count - 1].changeAmount
            if prevChange > 0 && prevChange < dustLimit { return nil }
        }
        guard !allocs.isEmpty else { return nil }
        guard allocs.reduce(Int64(0)) { $0 + $1.destAmount } == amount else { return nil }
        for a in allocs {
            let funding = a.vault.fundingAmount ?? 0
            guard a.destAmount + a.changeAmount + PQSBC.fee == funding else { return nil }
            guard a.destAmount >= dustLimit else { return nil }
            guard a.changeAmount == 0 || a.changeAmount >= dustLimit else { return nil }
        }
        return allocs
    }

    /// The largest amount the wallet can send in one go: every vault
    /// that can pay at least 1,000 litoshis after the fee, each spent
    /// in full (change 0). Used by the MAX button.
    static func maxSendable(vaults: [Vault]) -> (amount: Int64, vaultCount: Int) {
        let usable = vaults.filter {
            !$0.isSpent && $0.fundingConfirmed && ($0.fundingAmount ?? 0) - PQSBC.fee >= dustLimit
        }
        let amount = usable.reduce(Int64(0)) { $0 + (($1.fundingAmount ?? 0) - PQSBC.fee) }
        return (amount, usable.count)
    }
}

// MARK: - Wallet model

@MainActor
final class WalletModel: ObservableObject {
    @Published var isUnlocked = false
    @Published var store = WalletStore()
    @Published var lastError: String?
    @Published var isBusy = false
    /// Optional USD price for one LTC, from CoinGecko's public price
    /// endpoint (no key, no account). Nil when it cannot be fetched —
    /// the wallet never invents a price, it just shows LTC only.
    @Published var ltcPriceUSD: Double?

    /// The password-derived key for the currently unlocked session, held in
    /// memory only. One key for the whole store (store-level salt), so it
    /// decrypts every vault — and so Face ID unlock can restore it from
    /// the Keychain without the password. Cleared on lock.
    private var sessionKey: Data?

    private var storeURL: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("pqsb-wallet-store.json")
    }

    var network: PQSBNetwork { store.network }

    /// Vaults on the currently selected network only. Vaults from the
    /// other network still exist in the store (they are real funds),
    /// but they are never counted in this network's balance, never
    /// offered as receive addresses, and never spent on this network.
    /// Switching networks without this scoping was half of the
    /// "can't switch off testnet" bug: the balance and the receive
    /// address both kept showing testnet vaults after the toggle.
    var networkVaults: [Vault] {
        store.vaults.filter { $0.network == store.network }
    }

    /// ONE unified balance: every unspent vault on this network, added together.
    var totalBalance: Int64 {
        networkVaults.filter { !$0.isSpent }.reduce(0) { $0 + $1.balanceLitoshis }
    }

    /// Confirmed part of the unified balance (in a block).
    var confirmedBalance: Int64 {
        networkVaults.reduce(0) { $0 + $1.confirmedBalance }
    }

    /// Mempool part of the unified balance — shown separately, never
    /// counted as confirmed. A spend still in the mempool leaves its
    /// change here until a block includes it.
    var unconfirmedBalance: Int64 {
        networkVaults.reduce(0) { $0 + $1.unconfirmedBalance }
    }

    /// Vaults that were spent/retired and then received funds anyway.
    /// Surfaced as a warning in the Balance tab — never hidden.
    var retiredVaultsWithIncoming: [Vault] {
        networkVaults.filter { $0.isSpent && ($0.retiredIncomingAmount ?? 0) > 0 }
    }

    /// The vault currently offered on the Receive tab, if it is still
    /// unfunded, unspent, and on the selected network.
    var currentReceiveVault: Vault? {
        guard let id = store.currentReceiveVaultID else { return nil }
        return store.vaults.first { $0.id == id && $0.network == store.network && !$0.isSpent && ($0.fundingAmount ?? 0) == 0 }
    }

    /// Make sure the Receive tab always offers a fresh, unfunded vault.
    /// Called when Receive appears and when a refresh finds the current
    /// receive vault funded. Never reuses a funded, spent, or retired
    /// vault as the receive address.
    func ensureFreshReceiveVault() {
        guard isUnlocked else { return }
        if currentReceiveVault != nil { return }
        if let vault = createVault() {
            store.currentReceiveVaultID = vault.id
            saveStore()
        }
    }

    /// Make a NEW receive address, unconditionally: generate a fresh
    /// vault and offer it, replacing the current one. This is what
    /// the Receive tab's "New address" button must do. The old
    /// `ensureFreshReceiveVault()` returns early when an unfunded
    /// vault already exists — which is always, right after one is
    /// generated — so wiring the button to it made the button do
    /// nothing at all. The replaced vault stays in the store and
    /// stays valid until spent; it is just no longer offered.
    func makeNewReceiveVault() {
        guard isUnlocked else { return }
        if let vault = createVault() {
            store.currentReceiveVaultID = vault.id
            saveStore()
        }
        // createVault sets lastError on failure, so a failed
        // generation is surfaced instead of silently doing nothing.
    }

    var fundedVaults: [Vault] {
        networkVaults.filter { !$0.isSpent && ($0.fundingAmount ?? 0) > 0 }
    }

    /// Funded AND confirmed vaults: the only ones a send may use.
    var spendableVaults: [Vault] {
        fundedVaults.filter { $0.fundingConfirmed }
    }

    /// The largest amount any ONE vault can send (its balance minus the
    /// fee is the max sendable amount). The unified total across vaults
    /// is not spendable in one send — a PQSB spend has a single input.
    var largestSingleVaultBalance: Int64 {
        fundedVaults.map { $0.fundingAmount ?? 0 }.max() ?? 0
    }

    /// The smallest funded vault that can cover `amount` + the fee.
    /// Used by Send to auto-select a covering vault instead of failing
    /// on the vault the user happened to pick first.
    func vaultCovering(amount: Int64) -> Vault? {
        let fee = PQSBC.fee
        return spendableVaults
            .filter { ($0.fundingAmount ?? 0) >= amount + fee }
            .min(by: { ($0.fundingAmount ?? 0) < ($1.fundingAmount ?? 0) })
    }

    /// What a funding check found. `.unreachable` (explorer down) and
    /// `.changed` (funding UTXO gone or a different value) are
    /// different failures with different messages: an outage must
    /// never be reported as "its funding changed".
    enum FundingCheck {
        case ok
        case changed
        case unreachable
    }

    /// Live check, right before solving (and again right before
    /// broadcast): re-read the explorer and confirm the vault's
    /// funding UTXO is still there and is exactly the value the app
    /// cached. If the cached amount ever disagrees with the chain
    /// (stale refresh, summed UTXOs, double-spend), the send must not
    /// be built. Returns `.unreachable` when the explorer cannot be
    /// reached at all — the caller reports that as an outage, not as
    /// changed funding, and does not broadcast on doubt.
    func validateFundingUTXO(_ vault: Vault) async -> FundingCheck {
        guard let txid = vault.fundingTxid, let vout = vault.fundingVout,
              let amount = vault.fundingAmount else { return .changed }
        guard let utxos = try? await ExplorerAPI.utxos(address: vault.address, network: vault.network) else {
            return .unreachable
        }
        return utxos.contains { $0.txid == txid && $0.vout == vout && $0.value == amount } ? .ok : .changed
    }

    /// After a broadcast attempt failed on every route, check whether
    /// the spend actually went out anyway: if the funding UTXO is now
    /// spent, the spending txid is the broadcast transaction (nothing
    /// else can spend this one-use vault). Returns that txid, or nil
    /// when the UTXO is still unspent. The caller must treat a found
    /// txid as a SUCCESS — never discard the change vault for it, and
    /// never retry the send (a retry would conflict with the tx that
    /// is already out).
    func checkSpendBroadcast(fundingTxid: String, fundingVout: Int, network: PQSBNetwork) async -> String? {
        guard let spent = try? await ExplorerAPI.outspend(txid: fundingTxid, vout: fundingVout, network: network),
              spent.spent, let txid = spent.txid else { return nil }
        return txid
    }

    /// Remove a vault that was created for a send that never broadcast
    /// (e.g. the change vault from a failed or cancelled solve). Only
    /// removes vaults that never received funds, so a change vault from
    /// a successful broadcast — which has a funding txid by then — is
    /// never touched.
    ///
    /// NEVER discards a vault with a pending funding txid: once a
    /// spend has been signed, its transaction may already be on the
    /// chain even if the broadcast call reported failure (the
    /// explorer can lag the mempool, and a single immediate outspend
    /// check can miss it). The Dec 6 loss was exactly this: the
    /// broadcast threw, the outspend check missed the just-broadcast
    /// tx c7a93c1d…, and this function deleted the change vault —
    /// 44,985,470 litoshis to ltc1qdyr… — while the tx was actually
    /// out. A pending vault is reconciled by the next refresh
    /// instead (see refreshVaults): it is funded from the tx if the
    /// tx exists, and only cleared when the tx is absent AND the
    /// parent UTXO is still unspent. Safe to discard: a vault whose
    /// solve failed before any transaction was signed.
    func discardUnfundedVault(_ id: UUID) {
        store.vaults.removeAll {
            $0.id == id && ($0.fundingAmount ?? 0) == 0 && $0.fundingTxid == nil && $0.pendingFundingTxid == nil
        }
        saveStore()
    }

    // MARK: lock / unlock

    func storeExists() -> Bool {
        FileManager.default.fileExists(atPath: storeURL.path)
    }

    /// The known plaintext the store verifier encrypts. Never a secret.
    static let verifierPlaintext = "pqsb-wallet-verifier-v1"

    /// Check a store key against the store's verifier (creating it
    /// first when the store has none and the key is already proven by
    /// a vault trial-decrypt — or, for a store with no vaults at all,
    /// by the fact that this unlock is creating it). Returns false
    /// when the key is wrong.
    private func verifyOrCreateVerifier(store: inout WalletStore, key: Data) -> Bool {
        if let verifier = store.verifier {
            return (try? WalletCrypto.decrypt(verifier, key: key)) == Data(Self.verifierPlaintext.utf8)
        }
        if let vault = store.vaults.first {
            guard (try? WalletCrypto.decrypt(vault.encryptedSecret, key: key)) != nil else { return false }
        }
        // No verifier and (no vaults, or the vault check just passed):
        // this key is the store's key — seal the verifier with it.
        guard let sealed = try? WalletCrypto.encrypt(Data(Self.verifierPlaintext.utf8), key: key) else { return false }
        store.verifier = sealed
        return true
    }

    /// Unlock with the password. On first run this creates the store.
    /// Returns false if the password is wrong. The password is ALWAYS
    /// verified — via the store verifier when one exists — including
    /// when the store has zero vaults.
    func unlock(password: String) -> Bool {
        guard password.count >= 8 else {
            lastError = "Password must be at least 8 characters."
            return false
        }
        if storeExists() {
            guard let data = try? Data(contentsOf: storeURL),
                  let decoded = try? JSONDecoder().decode(WalletStore.self, from: data) else {
                lastError = "Wallet store is unreadable. It may be corrupt — do not delete it; back it up first."
                return false
            }
            var store = decoded
            if store.salt.isEmpty { store.salt = WalletCrypto.randomBytes(16) }
            guard let key = WalletCrypto.deriveKey(password: password, salt: store.salt) else {
                lastError = "Could not derive the key. Try again."
                return false
            }
            guard verifyOrCreateVerifier(store: &store, key: key) else {
                lastError = "Wrong password."
                return false
            }
            sessionKey = key
            self.store = store
            saveStore() // persists a salt / verifier for very old stores that lacked one
        } else {
            var fresh = WalletStore()
            fresh.salt = WalletCrypto.randomBytes(16)
            guard let key = WalletCrypto.deriveKey(password: password, salt: fresh.salt) else {
                lastError = "Could not derive the key. Try again."
                return false
            }
            guard let sealed = try? WalletCrypto.encrypt(Data(Self.verifierPlaintext.utf8), key: key) else {
                lastError = "Could not create the wallet. Try again."
                return false
            }
            fresh.verifier = sealed
            sessionKey = key
            store = fresh
            saveStore()
        }
        isUnlocked = true
        lastError = nil
        return true
    }

    func lock() {
        sessionKey = nil
        store = WalletStore()
        isUnlocked = false
        refreshFaceIDAvailability()
    }

    /// Enable Face ID unlock: stores the current session's derived key in
    /// the Keychain. The password stays the fallback.
    func enableFaceID() -> Bool {
        guard let key = sessionKey else { return false }
        let ok = Keychain.saveDerivedKey(key)
        if ok { refreshFaceIDAvailability() }
        return ok
    }

    /// True while a Face ID attempt is in flight. One attempt at a
    /// time, ever: without this guard a double-tap (or a re-render
    /// while a sheet is up) started two biometric prompts at once.
    /// A failure ends the attempt — there is no auto-retry, no loop,
    /// and the password field stays usable. The user taps
    /// "Unlock with Face ID" again only if they choose to.
    @Published var faceIDInFlight = false

    /// Whether a Face ID derived key exists, cached once — the lock
    /// screen reads ONLY this flag. Never call Keychain.hasDerivedKey()
    /// from a view body: it ran SecItemCopyMatching on the
    /// biometry-protected item on every re-render, so every keystroke
    /// in the password field prompted Face ID, and the stray prompts
    /// broke the real unlock attempt. This flag is refreshed only on
    /// lock-screen appear and after Face ID is enabled/disabled, never
    /// on keystrokes or re-renders.
    @Published var faceIDAvailable = false

    /// Refresh the cached Face ID flag (one Keychain query, no prompt —
    /// see Keychain.hasDerivedKey). Called from the lock screen's
    /// onAppear and after enableFaceID().
    func refreshFaceIDAvailability() {
        faceIDAvailable = Keychain.hasDerivedKey()
    }

    /// Try Face ID unlock. Returns true if the Keychain key opened the store.
    /// The store verifier is checked here too, so a stale or wrong
    /// Keychain key cannot open a wallet with zero vaults.
    /// Exactly ONE biometric prompt per call: evaluatePolicy does the
    /// check, and loadDerivedKey reads with the UI skipped (see
    /// Keychain.loadDerivedKey). A failure or a cancel returns false
    /// and leaves the password path untouched.
    func unlockWithFaceID() async -> Bool {
        guard !faceIDInFlight else { return false }
        faceIDInFlight = true
        defer { faceIDInFlight = false }
        let context = LAContext()
        context.localizedReason = "Unlock PQSB Wallet"
        context.localizedCancelTitle = "Use Password"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else { return false }
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                                   localizedReason: "Unlock PQSB Wallet"),
                  let key = Keychain.loadDerivedKey(context: context),
                  storeExists(),
                  let data = try? Data(contentsOf: storeURL),
                  var decoded = try? JSONDecoder().decode(WalletStore.self, from: data) else { return false }
            guard verifyOrCreateVerifier(store: &decoded, key: key) else { return false }
            sessionKey = key
            store = decoded
            saveStore()
            isUnlocked = true
            lastError = nil
            return true
        } catch {
            return false
        }
    }

    // MARK: vaults

    func createVault() -> Vault? {
        guard isUnlocked, let key = sessionKey else { return nil }
        guard let (address, secret, limits) = PQSBC.newLock(network: store.network) else {
            lastError = "Vault generation failed. Try again."
            return nil
        }
        guard let sealed = try? WalletCrypto.encrypt(secret, key: key) else {
            lastError = "Vault encryption failed."
            return nil
        }
        let vault = Vault(id: UUID(), address: address, network: store.network, createdAt: Date(),
                          encryptedSecret: sealed, isSpent: false, limits: limits)
        store.vaults.append(vault)
        saveStore()
        return vault
    }

    func decryptSecret(for vault: Vault) -> Data? {
        guard let key = sessionKey else { return nil }
        return try? WalletCrypto.decrypt(vault.encryptedSecret, key: key)
    }

    func saveStore() {
        guard let data = try? JSONEncoder().encode(store) else { return }
        try? data.write(to: storeURL, options: [.atomic])
    }

    /// Switch networks. The old implementation only stored the new
    /// network and saved — the current receive vault (a testnet
    /// address) stayed offered, the balances kept summing testnet
    /// vaults, and nothing re-checked the chain, so the app looked
    /// exactly the same after the toggle: the "can't switch off
    /// testnet" bug. Switching now drops the offered receive address
    /// (a fresh one is generated on the new network), refreshes
    /// balances against the new network's explorer, and offers a
    /// fresh receive vault. Vaults from the old network stay in the
    /// store, untouched, and are still listed under Settings >
    /// Advanced > Vaults.
    func setNetwork(_ network: PQSBNetwork) {
        guard network != store.network else { return }
        store.network = network
        store.currentReceiveVaultID = nil
        saveStore()
        Task {
            await refreshBalances()
            ensureFreshReceiveVault()
        }
    }

    /// Fetch the LTC/USD price (CoinGecko, public, no key). Best
    /// effort: any failure leaves the price unset and the UI shows
    /// LTC only — a missing price is never an error.
    func fetchPrice() async {
        guard let url = URL(string: "https://api.coingecko.com/api/v3/simple/price?ids=litecoin&vs_currencies=usd") else { return }
        var request = URLRequest(url: url)
        request.timeoutInterval = 10
        request.setValue("PQSBWallet/0.1", forHTTPHeaderField: "User-Agent")
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ltc = json["litecoin"] as? [String: Any],
              let usd = ltc["usd"] as? Double,
              usd.isFinite, usd > 0, usd < 1_000_000 else { return }
        ltcPriceUSD = usd
    }

    // MARK: balances (auto vault management)

    /// Refresh every vault against the explorer, using the same rules as
    /// the background task (see BackgroundVaultManager). Change vaults
    /// need no special handling here: a change vault is just a vault
    /// whose funding UTXO is the spend's change output, so the refresh
    /// picks it up and tracks it like any other vault — no user action.
    /// If the current receive vault was funded by this refresh, a fresh
    /// receive vault is generated immediately, so Receive never offers
    /// the funded one again.
    func refreshBalances() async {
        guard isUnlocked else { return }
        isBusy = true
        defer { isBusy = false }
        let currentID = store.currentReceiveVaultID
        let wasFunded = store.vaults.first { $0.id == currentID }?.fundingAmount ?? 0
        store.vaults = await BackgroundVaultManager.refreshVaults(store.vaults)
        store.lastBackgroundRefreshAt = Date()
        saveStore()
        await reconcileSpendOutputs()
        if let id = currentID,
           let vault = store.vaults.first(where: { $0.id == id }),
           (vault.fundingAmount ?? 0) > 0, wasFunded == 0 {
            ensureFreshReceiveVault()
        }
    }

    /// Startup self-check: reconcile the store against the chain.
    /// For every spend the wallet recorded, fetch the transaction and
    /// look at its outputs. A P2WSH output whose address no vault in
    /// the store claims is either a change vault whose record was
    /// lost, or a P2WSH destination the user sent to. It is recorded
    /// permanently in store.lostChange and shown as a warning in
    /// Settings > Vaults — never hidden, never counted in the balance.
    /// The destination address of sends made after this fix is
    /// recorded in history and excluded, so a P2WSH destination is
    /// not flagged; older sends have no recorded destination, so
    /// their flagged outputs carry that ambiguity in the warning
    /// text. Only spends not yet reconciled are fetched, so this
    /// costs one explorer call per new spend, not one per refresh.
    func reconcileSpendOutputs() async {
        guard isUnlocked else { return }
        let knownAddresses = Set(store.vaults.map { $0.address })
        let destinations = Set(store.history.compactMap { $0.destination })
        // (spend txid, the network of the vault that made it): a spend
        // is fetched on its own vault's network, not the currently
        // selected one — Ash's spends span both networks.
        let spends = store.vaults.compactMap { v -> (String, PQSBNetwork)? in
            guard let txid = v.spendTxid else { return nil }
            return (txid, v.network)
        }
        let pending = spends.filter { !store.reconciledSpendTxids.contains($0.0) }
        guard !pending.isEmpty else { return }
        for (txid, network) in pending {
            defer { store.reconciledSpendTxids.append(txid) }
            guard let tx = try? await ExplorerAPI.fetchTx(txid: txid, network: network) else { continue }
            for vout in tx.vout {
                guard vout.scriptpubkey_type == "v0_p2wsh",
                      let address = vout.scriptpubkey_address,
                      let value = vout.value,
                      !knownAddresses.contains(address),
                      !destinations.contains(address),
                      !store.lostChange.contains(where: { $0.address == address && $0.spendTxid == txid }) else { continue }
                store.lostChange.append(LostChange(id: UUID(), spendTxid: txid, address: address,
                                                   amountLitoshis: value, detectedAt: Date(), network: network))
            }
        }
        saveStore()
    }
}
