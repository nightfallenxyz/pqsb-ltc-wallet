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

    var balanceLitoshis: Int64 { isSpent ? 0 : (fundingAmount ?? 0) }
}

struct HistoryEntry: Codable, Identifiable {
    var id: UUID
    var date: Date
    var kind: String // "receive" or "send"
    var txid: String
    var amountLitoshis: Int64
    var note: String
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
