import Foundation

/// Litecoin network the wallet is pointed at. Testnet is the default: this
/// is experimental software, so real mainnet funds are opt-in in Settings.
enum PQSBNetwork: String, Codable, CaseIterable {
    case testnet
    case mainnet

    var displayName: String {
        switch self {
        case .testnet: return "Litecoin Testnet"
        case .mainnet: return "Litecoin Mainnet"
        }
    }

    /// Short name passed to the C core ("test" / "main").
    var cName: String {
        switch self {
        case .testnet: return "test"
        case .mainnet: return "main"
        }
    }

    var explorerBase: String {
        switch self {
        case .testnet: return "https://litecoinspace.org/testnet/api"
        case .mainnet: return "https://litecoinspace.org/api"
        }
    }

    /// XChain encoder path used for broadcast (proven in the mainnet and
    /// testnet PQSB runs). This is a public Litecoin API, not a wallet server.
    var xchainPath: String {
        switch self {
        case .testnet: return "TLTC"
        case .mainnet: return "LTC"
        }
    }
}

/// One PQSB vault: a fresh level-80 lock, one UTXO, one send. The secret is
/// stored AES-GCM encrypted under the password-derived key; it is only ever
/// decrypted in memory, for the seconds a spend is being built or solved.
struct Vault: Codable, Identifiable {
    var id: UUID
    var address: String
    var network: PQSBNetwork
    var createdAt: Date
    /// AES-GCM sealed box (combined form: nonce + ciphertext + tag).
    var encryptedSecret: Data
    var isSpent: Bool
    /// Funding UTXO, once seen on-chain.
    var fundingTxid: String?
    var fundingVout: Int?
    var fundingAmount: Int64?
    /// Spend txid, once broadcast.
    var spendTxid: String?
    /// Confirmed part of the funding UTXO(s) (in a block). Nil on vaults
    /// created before this field existed — the accessors below fall back
    /// to `fundingConfirmed` / `fundingAmount` for those.
    var confirmedAmount: Int64?
    /// Mempool (unconfirmed) part of the funding UTXO(s).
    var unconfirmedAmount: Int64?
    /// Whether the funding UTXO is confirmed. A spend that is still in
    /// the mempool (like tx 06b72103… at first check) is unconfirmed:
    /// its change is pending, not confirmed, until a block includes it.
    var fundingConfirmed: Bool = false
    var lastCheckedAt: Date?
    /// Funds sent to this vault AFTER it was spent/retired. Surfaced in
    /// the UI as a warning, never silently hidden or counted in the
    /// balance — a retired vault must never be reused as a receive
    /// address, but coins sent to it by mistake are still real coins.
    var retiredIncomingAmount: Int64?
    /// True if this vault was created as change from a send.
    var isChange: Bool = false
    /// The txid of the signed spend that will fund this change vault,
    /// set BEFORE the spend is broadcast (see executeSend). This is
    /// what makes a change vault survive a broadcast that the app
    /// thinks failed, or a crash between broadcast and bookkeeping:
    /// the vault is never discarded while this is set, and the next
    /// refresh reconciles it against that transaction on-chain.
    /// The Dec 6 loss (44,985,470 litoshis to ltc1qdyr… from spend
    /// c7a93c1d…) happened because the old code had no such field:
    /// the broadcast threw, the one-shot outspend check missed the
    /// just-broadcast tx, and discardUnfundedVault deleted the change
    /// vault — secret and all — while the tx was actually out.
    var pendingFundingTxid: String?
    /// The funding UTXO of the vault whose spend will fund this
    /// change vault. If the pending spend txid never appears on-chain
    /// AND this parent UTXO is still unspent, the spend definitively
    /// never went out and the pending flag may be cleared. Without
    /// the parent check, a 404 from the explorer alone must never
    /// clear a pending vault — the explorer can lag the mempool.
    var pendingParentTxid: String?
    var pendingParentVout: Int?
    /// The PQSB gate limits (D) this vault was built with, one per
    /// position. Stored per vault because the secret blob carries no
    /// limits, and the limits change the script and therefore the
    /// address: the same secret under different limits is a different
    /// vault. `nil` means LEGACY: every vault made before the 2026-12-06
    /// fix was built with the all-59 TEST limits {59×9} by mistake
    /// (forgery bound ~2^-56, owner tries ~221), and stays spendable
    /// only under those limits. New vaults store the real level-80
    /// limits {56,59,59,59,59,59,59,59,59} (forgery ~2^-80, owner
    /// tries ~3.7B). Never re-derive a legacy vault's address or job
    /// with the real limits.
    var limits: [Int]?
    /// The limits to use for this vault: its stored limits, or the
    /// legacy all-59 limits for vaults made before the fix.
    var effectiveLimits: [Int] { limits ?? PQSBC.limitsLegacy }
    /// True if this vault is a pre-fix legacy (all-59) vault.
    var isLegacyLimits: Bool { limits == nil }

    var balanceLitoshis: Int64 { isSpent ? 0 : (fundingAmount ?? 0) }

    /// Confirmed balance of this vault (0 when spent or unconfirmed).
    var confirmedBalance: Int64 {
        isSpent ? 0 : (confirmedAmount ?? (fundingConfirmed ? (fundingAmount ?? 0) : 0))
    }

    /// Unconfirmed (mempool) balance of this vault.
    var unconfirmedBalance: Int64 {
        isSpent ? 0 : (unconfirmedAmount ?? (fundingConfirmed ? 0 : (fundingAmount ?? 0)))
    }

    /// One-line status for the vault list, including the retired-incoming
    /// warning and whether the vault is change from a send.
    var statusLabel: String {
        if pendingFundingTxid != nil && fundingTxid == nil {
            return "Change pending — spend not seen on-chain yet"
        }
        if isSpent {
            if let incoming = retiredIncomingAmount, incoming > 0 {
                return "Spent — retired ⚠ \(LTC.format(incoming)) sent here after spending"
            }
            return "Spent — retired"
        }
        let role = isChange ? " • change" : ""
        if (fundingAmount ?? 0) > 0 {
            return (fundingConfirmed ? "Funded • confirmed" : "Funded • unconfirmed") + role
        }
        return "Unfunded" + role
    }
}

struct HistoryEntry: Codable, Identifiable {
    var id: UUID
    var date: Date
    var kind: String // "receive" or "send"
    var txid: String
    var amountLitoshis: Int64
    var note: String
    /// Destination address of a send (nil on entries made before this
    /// field existed). The lost-change self-check uses it to tell a
    /// P2WSH destination apart from a lost change output.
    var destination: String?
}

/// A P2WSH output of one of the wallet's own spends that no vault in
/// the store claims. Most often this is change whose vault record was
/// lost — the Dec 6 case: 44,985,470 litoshis at ltc1qdyr… from spend
/// c7a93c1d…. It is recorded permanently and shown as a warning, never
/// hidden: the coins are real and on-chain, but without the vault's
/// secret the app cannot spend them, and no seed phrase can rebuild
/// them. It is also possible the output is a P2WSH destination the
/// user sent to (see the note in reconcileSpendOutputs); the warning
/// says so.
struct LostChange: Codable, Identifiable {
    var id: UUID
    var spendTxid: String
    var address: String
    var amountLitoshis: Int64
    var detectedAt: Date
    /// Network of the spend (nil on entries made before this field
    /// existed — the UI falls back to mainnet for the explorer link).
    /// Optional on purpose: a new required field would make old
    /// store files undecodable.
    var network: PQSBNetwork?
}

/// The on-disk wallet store. The file itself holds no plaintext secrets:
/// every vault's secret is AES-GCM encrypted.
struct WalletStore: Codable {
    var vaults: [Vault] = []
    var history: [HistoryEntry] = []
    var network: PQSBNetwork = .testnet
    /// PBKDF2 salt for the whole store. One derived key decrypts every
    /// vault, which is what makes Face ID unlock possible (the Keychain
    /// holds that one key). Per-vault salts would have made Face ID unable
    /// to decrypt later vaults.
    var salt: Data = Data()
    /// Password verifier: the known plaintext
    /// "pqsb-wallet-verifier-v1" encrypted with the store key. Unlock
    /// ALWAYS checks this, even when the store has zero vaults — a
    /// wrong password must never open an empty wallet (trial-decrypting
    /// the first vault alone cannot check that case). Stores created
    /// before this field existed get a verifier on their next
    /// successful unlock (verified against a vault first, when one
    /// exists); a store with no vaults and no verifier accepts the
    /// password once and creates the verifier then.
    var verifier: Data?
    /// The vault currently shown on the Receive tab. Always an unfunded,
    /// unspent vault: as soon as it is funded, a fresh one is generated
    /// and this moves to it, so the same receive address is never shown
    /// twice. Older receive vaults stay valid until spent, they are just
    /// no longer offered as the receive address.
    var currentReceiveVaultID: UUID?
    /// When vaults were last checked against the explorer, foreground or
    /// background. Shown in the Balance tab so "auto-managed" is visible.
    var lastBackgroundRefreshAt: Date?
    /// P2WSH outputs of the wallet's own spends that no vault claims
    /// (see LostChange). Recorded by the startup self-check, shown as
    /// a permanent warning in Settings > Vaults.
    var lostChange: [LostChange] = []
    /// Spend txids the lost-change self-check has already reconciled,
    /// so it does not re-fetch the same transactions on every refresh.
    var reconciledSpendTxids: [String] = []
}

enum LTC {
    static func format(_ litoshis: Int64) -> String {
        let whole = litoshis / 100_000_000
        let frac = abs(litoshis % 100_000_000)
        return String(format: "%lld.%08lld LTC", whole, frac)
    }

    static func parse(_ text: String) -> Int64? {
        let t = text.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "LTC", with: "")
            .trimmingCharacters(in: .whitespaces)
        guard let d = Decimal(string: t, locale: Locale(identifier: "en_US_POSIX")), d >= 0 else { return nil }
        var v = d * 100_000_000
        var rounded = Decimal()
        NSDecimalRound(&rounded, &v, 0, .plain)
        return (rounded as NSDecimalNumber).int64Value
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        var h = hex
        if h.count % 2 != 0 { return nil }
        var data = Data()
        while !h.isEmpty {
            let byte = h.prefix(2)
            h = String(h.dropFirst(2))
            guard let v = UInt8(byte, radix: 16) else { return nil }
            data.append(v)
        }
        self = data
    }

    /// Display order (what explorers show) <-> wire order (what a tx serializes).
    var reversedBytes: Data { Data(reversed()) }
}
