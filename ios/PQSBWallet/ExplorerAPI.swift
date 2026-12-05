import Foundation

/// Network access for the all-local wallet. This is the ONLY network use:
/// public Litecoin explorer APIs for balance/history/broadcast. There is no
/// private wallet server, no account, and no custodial backend — the phone
/// holds the vaults and solves the puzzles itself.
///
/// - Balances/UTXOs/history: litecoinspace.org (mempool.space for Litecoin).
/// - Broadcast: XChain encoder (encoder.xchain.io), the route that proved
///   reliable for the mainnet and testnet PQSB spends in December 2025/2026.
///   It takes a raw transaction hex and returns its txid; no API key.
enum ExplorerAPI {
    struct UTXO: Decodable {
        var txid: String
        var vout: Int
        var value: Int64
        var status: Status?
        struct Status: Decodable { var confirmed: Bool? }
    }

    struct AddressInfo: Decodable {
        var chain_stats: ChainStats?
        struct ChainStats: Decodable {
            var funded_txo_count: Int?
            var funded_txo_sum: Int64?
            var spent_txo_count: Int?
            var spent_txo_sum: Int64?
        }
    }

    private static func get<T: Decodable>(_ url: URL) async throws -> T {
        var request = URLRequest(url: url)
        request.setValue("PQSBWallet/0.1 (Litecoin PQSB wallet)", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    /// Confirmed + unconfirmed UTXOs for an address, in explorer order.
    static func utxos(address: String, network: PQSBNetwork) async throws -> [UTXO] {
        let url = URL(string: "\(network.explorerBase)/address/\(address)/utxo")!
        return try await get(url)
    }

    /// Broadcast a raw transaction (hex) and return its txid.
    static func broadcast(rawHex: String, network: PQSBNetwork) async throws -> String {
        let url = URL(string: "https://encoder.xchain.io/\(network.xchainPath)/")!
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        // A browser-like User-Agent: the encoder's Cloudflare front door
        // rejected the default URLSession/ Python urllib agent in testing.
        request.setValue("Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1",
                         forHTTPHeaderField: "User-Agent")
        let body: [String: Any] = [
            "jsonrpc": "2.0",
            "method": "broadcast_tx",
            "params": [rawHex],
            "id": 1,
        ]
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }
        struct RPCResult: Decodable { var result: String?; var error: RPCError? }
        struct RPCError: Decodable { var message: String? }
        let decoded = try JSONDecoder().decode(RPCResult.self, from: data)
        if let txid = decoded.result { return txid }
        throw NSError(domain: "PQSBWallet", code: 1,
                      userInfo: [NSLocalizedDescriptionKey: decoded.error?.message ?? "Broadcast failed."])
    }

    /// Explorer page for a transaction (opened in Safari, not in-app).
    static func explorerTxURL(txid: String, network: PQSBNetwork) -> URL {
        switch network {
        case .testnet: return URL(string: "https://blockexplorer.one/litecoin/testnet/tx/\(txid)")!
        case .mainnet: return URL(string: "https://litecoinspace.org/tx/\(txid)")!
        }
    }
}
