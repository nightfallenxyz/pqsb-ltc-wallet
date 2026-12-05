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

    static func loadDerivedKey(context: LAContext) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    static func hasDerivedKey() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: false,
        ]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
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

    /// Generate a fresh level-80 vault. Returns (address, secret blob).
    static func newLock(network: PQSBNetwork) -> (address: String, secret: Data)? {
        var addressBuf = [CChar](repeating: 0, count: 128)
        var secret = Data(count: Int(PQSB_WALLET_SECRET_LEN))
        var secretLen = 0
        let rc = secret.withUnsafeMutableBytes { secretPtr in
            network.cName.withCString { netPtr in
                pqsb_wallet_new_lock(&addressBuf, addressBuf.count,
                                     secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                     &secretLen, netPtr)
            }
        }
        guard rc == 0, secretLen == Int(PQSB_WALLET_SECRET_LEN) else { return nil }
        return (String(cString: addressBuf), secret)
    }

    static func address(for secret: Data, network: PQSBNetwork) -> String? {
        var addressBuf = [CChar](repeating: 0, count: 128)
        let rc = secret.withUnsafeBytes { secretPtr in
            network.cName.withCString { netPtr in
                pqsb_wallet_lock_address(secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                         secret.count, &addressBuf, addressBuf.count, netPtr)
            }
        }
        guard rc == 0 else { return nil }
        return String(cString: addressBuf)
    }

    /// Build the solver job for a spend template. `fundingTxid` is display order.
    static func buildJob(secret: Data, fundingTxid: Data, fundingVout: UInt32, fundingAmount: Int64,
                         destScript: Data, destAmount: Int64,
                         changeScript: Data?, changeAmount: Int64,
                         sequence: UInt32) -> Data? {
        var job = Data(count: 16384)
        var jobLen = 0
        let jobCap = job.count // read before withUnsafeMutableBytes: Swift forbids touching `job` inside it
        let rc = secret.withUnsafeBytes { secretPtr in
            fundingTxid.withUnsafeBytes { txidPtr in
                destScript.withUnsafeBytes { destPtr in
                    job.withUnsafeMutableBytes { jobPtr in
                        if let changeScript {
                            return changeScript.withUnsafeBytes { changePtr in
                                pqsb_wallet_build_job(
                                    secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                    txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                    destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                    changePtr.baseAddress!.assumingMemoryBound(to: UInt8.self), changeScript.count, changeAmount,
                                    sequence, jobStart, jobCount,
                                    jobPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), jobCap, &jobLen)
                            }
                        } else {
                            return pqsb_wallet_build_job(
                                secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                nil, 0, 0,
                                sequence, jobStart, jobCount,
                                jobPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), jobCap, &jobLen)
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
    static func signSpend(secret: Data, fundingTxid: Data, fundingVout: UInt32, fundingAmount: Int64,
                          destScript: Data, destAmount: Int64,
                          changeScript: Data?, changeAmount: Int64,
                          sequence: UInt32, locktime: UInt32) -> Data? {
        var raw = Data(count: 8192)
        var rawLen = 0
        let rawCap = raw.count // read before withUnsafeMutableBytes: Swift forbids touching `raw` inside it
        let rc = secret.withUnsafeBytes { secretPtr in
            fundingTxid.withUnsafeBytes { txidPtr in
                destScript.withUnsafeBytes { destPtr in
                    raw.withUnsafeMutableBytes { rawPtr in
                        if let changeScript {
                            return changeScript.withUnsafeBytes { changePtr in
                                pqsb_wallet_sign_spend(
                                    secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                    txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                    destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                    changePtr.baseAddress!.assumingMemoryBound(to: UInt8.self), changeScript.count, changeAmount,
                                    sequence, locktime,
                                    rawPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), rawCap, &rawLen)
                            }
                        } else {
                            return pqsb_wallet_sign_spend(
                                secretPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), secret.count,
                                txidPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), fundingVout, fundingAmount,
                                destPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), destScript.count, destAmount,
                                nil, 0, 0,
                                sequence, locktime,
                                rawPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), rawCap, &rawLen)
                        }
                    }
                }
            }
        }
        guard rc == 0, rawLen > 0 else { return nil }
        return raw.prefix(rawLen)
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
    /// - Unspent vault with UTXO(s): funding = sum of all UTXOs at the
    ///   address, split into confirmed / unconfirmed by the explorer's
    ///   `status.confirmed` (a mempool spend's change is pending, not
    ///   confirmed, until a block includes it).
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
        var out = vaults
        for index in out.indices {
            var vault = out[index]
            do {
                let utxos = try await ExplorerAPI.utxos(address: vault.address, network: vault.network)
                let confirmed = utxos.filter { $0.status?.confirmed == true }.reduce(0) { $0 + $1.value }
                let unconfirmed = utxos.filter { $0.status?.confirmed != true }.reduce(0) { $0 + $1.value }
                if vault.isSpent {
                    vault.retiredIncomingAmount = (confirmed + unconfirmed) > 0 ? (confirmed + unconfirmed) : nil
                } else if let first = utxos.first {
                    vault.fundingTxid = first.txid
                    vault.fundingVout = first.vout
                    vault.fundingAmount = confirmed + unconfirmed
                    vault.confirmedAmount = confirmed
                    vault.unconfirmedAmount = unconfirmed
                    vault.fundingConfirmed = confirmed > 0
                    vault.retiredIncomingAmount = nil
                } else if let fundingTxid = vault.fundingTxid, let fundingVout = vault.fundingVout {
                    let spent = try await ExplorerAPI.outspend(txid: fundingTxid, vout: fundingVout, network: vault.network)
                    if spent.spent {
                        vault.isSpent = true
                        vault.spendTxid = spent.txid
                        vault.fundingAmount = 0
                        vault.confirmedAmount = 0
                        vault.unconfirmedAmount = 0
                        vault.fundingConfirmed = false
                    } else {
                        vault.fundingTxid = nil
                        vault.fundingVout = nil
                        vault.fundingAmount = nil
                        vault.confirmedAmount = nil
                        vault.unconfirmedAmount = nil
                        vault.fundingConfirmed = false
                    }
                } else {
                    vault.fundingAmount = nil
                    vault.confirmedAmount = nil
                    vault.unconfirmedAmount = nil
                    vault.fundingConfirmed = false
                }
                vault.lastCheckedAt = Date()
            } catch {
                // Leave the cached state; the explorer is unreachable.
            }
            out[index] = vault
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

// MARK: - Wallet model

@MainActor
final class WalletModel: ObservableObject {
    @Published var isUnlocked = false
    @Published var store = WalletStore()
    @Published var lastError: String?
    @Published var isBusy = false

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

    /// ONE unified balance: every unspent vault, added together.
    var totalBalance: Int64 {
        store.vaults.filter { !$0.isSpent }.reduce(0) { $0 + $1.balanceLitoshis }
    }

    /// Confirmed part of the unified balance (in a block).
    var confirmedBalance: Int64 {
        store.vaults.reduce(0) { $0 + $1.confirmedBalance }
    }

    /// Mempool part of the unified balance — shown separately, never
    /// counted as confirmed. A spend still in the mempool leaves its
    /// change here until a block includes it.
    var unconfirmedBalance: Int64 {
        store.vaults.reduce(0) { $0 + $1.unconfirmedBalance }
    }

    /// Vaults that were spent/retired and then received funds anyway.
    /// Surfaced as a warning in the Balance tab — never hidden.
    var retiredVaultsWithIncoming: [Vault] {
        store.vaults.filter { $0.isSpent && ($0.retiredIncomingAmount ?? 0) > 0 }
    }

    /// The vault currently offered on the Receive tab, if it is still
    /// unfunded and unspent.
    var currentReceiveVault: Vault? {
        guard let id = store.currentReceiveVaultID else { return nil }
        return store.vaults.first { $0.id == id && !$0.isSpent && ($0.fundingAmount ?? 0) == 0 }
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

    var fundedVaults: [Vault] {
        store.vaults.filter { !$0.isSpent && ($0.fundingAmount ?? 0) > 0 }
    }

    // MARK: lock / unlock

    func storeExists() -> Bool {
        FileManager.default.fileExists(atPath: storeURL.path)
    }

    /// Unlock with the password. On first run this creates the store.
    /// Returns false if the password is wrong (trial-decrypt fails).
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
            // Verify the password by trial-decrypting the first vault, if any.
            if let vault = store.vaults.first {
                guard (try? WalletCrypto.decrypt(vault.encryptedSecret, key: key)) != nil else {
                    lastError = "Wrong password."
                    return false
                }
            }
            sessionKey = key
            self.store = store
            saveStore() // persists a salt for very old stores that lacked one
        } else {
            var fresh = WalletStore()
            fresh.salt = WalletCrypto.randomBytes(16)
            guard let key = WalletCrypto.deriveKey(password: password, salt: fresh.salt) else {
                lastError = "Could not derive the key. Try again."
                return false
            }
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
    }

    /// Enable Face ID unlock: stores the current session's derived key in
    /// the Keychain. The password stays the fallback.
    func enableFaceID() -> Bool {
        guard let key = sessionKey else { return false }
        return Keychain.saveDerivedKey(key)
    }

    /// Try Face ID unlock. Returns true if the Keychain key opened the store.
    func unlockWithFaceID() async -> Bool {
        let context = LAContext()
        context.localizedReason = "Unlock PQSB Wallet"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else { return false }
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                                   localizedReason: "Unlock PQSB Wallet"),
                  let key = Keychain.loadDerivedKey(context: context),
                  storeExists(),
                  let data = try? Data(contentsOf: storeURL),
                  let decoded = try? JSONDecoder().decode(WalletStore.self, from: data) else { return false }
            if let vault = decoded.vaults.first {
                guard (try? WalletCrypto.decrypt(vault.encryptedSecret, key: key)) != nil else { return false }
            }
            sessionKey = key
            store = decoded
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
        guard let (address, secret) = PQSBC.newLock(network: store.network) else {
            lastError = "Vault generation failed. Try again."
            return nil
        }
        guard let sealed = try? WalletCrypto.encrypt(secret, key: key) else {
            lastError = "Vault encryption failed."
            return nil
        }
        let vault = Vault(id: UUID(), address: address, network: store.network, createdAt: Date(),
                          encryptedSecret: sealed, isSpent: false)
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

    func setNetwork(_ network: PQSBNetwork) {
        store.network = network
        saveStore()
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
        if let id = currentID,
           let vault = store.vaults.first(where: { $0.id == id }),
           (vault.fundingAmount ?? 0) > 0, wasFunded == 0 {
            ensureFreshReceiveVault()
        }
    }
}
