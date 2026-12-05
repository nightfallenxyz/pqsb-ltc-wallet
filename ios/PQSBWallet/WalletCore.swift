import Foundation
import CryptoKit
import CommonCrypto
import LocalAuthentication
import Security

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

    var totalBalance: Int64 {
        store.vaults.filter { !$0.isSpent }.reduce(0) { $0 + $1.balanceLitoshis }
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

    // MARK: balances

    func refreshBalances() async {
        guard isUnlocked else { return }
        isBusy = true
        defer { isBusy = false }
        for index in store.vaults.indices where !store.vaults[index].isSpent {
            let vault = store.vaults[index]
            do {
                let utxos = try await ExplorerAPI.utxos(address: vault.address, network: vault.network)
                if let first = utxos.first {
                    store.vaults[index].fundingTxid = first.txid
                    store.vaults[index].fundingVout = first.vout
                    store.vaults[index].fundingAmount = first.value
                } else {
                    store.vaults[index].fundingTxid = nil
                    store.vaults[index].fundingVout = nil
                    store.vaults[index].fundingAmount = nil
                }
            } catch {
                // Leave the cached balance; the explorer is unreachable.
                lastError = "Could not reach the Litecoin explorer. Showing the last known balance."
            }
        }
        saveStore()
    }
}
