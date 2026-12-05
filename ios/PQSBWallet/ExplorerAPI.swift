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

    /// Outspend info for one UTXO: whether it has been spent, and by
    /// which transaction. Used by the background vault manager to retire
    /// a vault whose funding UTXO is gone even if the app never saw the
    /// spend broadcast (e.g. the app was killed mid-send).
    struct Outspend: Decodable {
        var spent: Bool
        var txid: String?
        var vin: Int?
        var status: UTXO.Status?
    }

    static func outspend(txid: String, vout: Int, network: PQSBNetwork) async throws -> Outspend {
        let url = URL(string: "\(network.explorerBase)/tx/\(txid)/outspend/\(vout)")!
        return try await get(url)
    }

    /// The exact JSON-RPC request body for an XChain `broadcast_tx` call.
    /// This must match the proven call used by the PC/web wallet and by the
    /// mainnet/testnet PQSB runs: `params` is an OBJECT with a `tx_hex`
    /// key — never a positional array.
    ///
    /// Bug history: the first all-local iOS build sent
    /// `"params": [rawHex]`, and the encoder answered
    /// "Missing required parameter: tx_hex" — the spend was signed but
    /// never broadcast. See `ios/tests/test_broadcast_request.py`.
    static func xchainBroadcastBody(rawHex: String) throws -> Data {
        let body: [String: Any] = [
            "jsonrpc": "2.0",
            "id": 1,
            "method": "broadcast_tx",
            "params": ["tx_hex": rawHex],
        ]
        return try JSONSerialization.data(withJSONObject: body)
    }

    /// Pull a txid out of an XChain encoder response, tolerating every
    /// shape the encoder has returned in practice:
    /// - JSON-RPC envelope with `result` = `{"txid": "..."}` (the shape
    ///   the PC/web wallet and the testnet cycle rely on), or `result`
    ///   as a bare txid string;
    /// - a bare top-level `{"txid": "..."}` (what the mainnet run log
    ///   recorded from the encoder);
    /// - an `error` member, either a string or an object with `message`.
    /// Throws with the encoder's own message when one is present.
    static func parseXChainBroadcastResponse(_ data: Data) throws -> String {
        let json = try JSONSerialization.jsonObject(with: data)
        guard let obj = json as? [String: Any] else {
            throw broadcastError("Broadcast failed: encoder returned an unreadable response.")
        }
        if let err = obj["error"] {
            if let s = err as? String { throw broadcastError("Broadcast failed: \(s)") }
            if let d = err as? [String: Any], let m = d["message"] as? String {
                throw broadcastError("Broadcast failed: \(m)")
            }
            throw broadcastError("Broadcast failed: \(err)")
        }
        if let result = obj["result"] {
            if let d = result as? [String: Any], let txid = d["txid"] as? String {
                return try validatedTxid(txid)
            }
            if let txid = result as? String { return try validatedTxid(txid) }
        }
        if let txid = obj["txid"] as? String { return try validatedTxid(txid) }
        throw broadcastError("Broadcast failed: encoder response had no txid.")
    }

    private static func validatedTxid(_ txid: String) throws -> String {
        let t = txid.trimmingCharacters(in: .whitespacesAndNewlines)
        let hex = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
        guard t.count == 64, t.unicodeScalars.allSatisfy({ hex.contains($0) }) else {
            throw broadcastError("Broadcast failed: encoder returned an invalid txid.")
        }
        return t.lowercased()
    }

    private static func broadcastError(_ message: String) -> NSError {
        NSError(domain: "PQSBWallet", code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }

    /// Broadcast via XChain, falling back to litecoinspace push
    /// (POST <explorerBase>/tx, raw hex as the body, txid as plain text)
    /// when XChain fails — the same two routes, in the same order, as
    /// the PC/web wallet's `broadcast()` in web/server.py. Returns the
    /// txid; if both routes fail, throws naming both failures.
    static func broadcast(rawHex: String, network: PQSBNetwork) async throws -> String {
        do {
            return try await broadcastXChain(rawHex: rawHex, network: network)
        } catch let xchainError {
            do {
                return try await broadcastLitecoinspace(rawHex: rawHex, network: network)
            } catch let fallbackError {
                throw broadcastError(
                    "Broadcast failed: XChain: \(xchainError.localizedDescription); " +
                    "litecoinspace: \(fallbackError.localizedDescription)")
            }
        }
    }

    /// Broadcast a raw transaction (hex) via XChain and return its txid.
    static func broadcastXChain(rawHex: String, network: PQSBNetwork) async throws -> String {
        let url = URL(string: "https://encoder.xchain.io/\(network.xchainPath)/")!
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        // A browser-like User-Agent: the encoder's Cloudflare front door
        // rejected the default URLSession/ Python urllib agent in testing.
        request.setValue("Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1",
                         forHTTPHeaderField: "User-Agent")
        request.httpBody = try xchainBroadcastBody(rawHex: rawHex)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw broadcastError("Broadcast failed: no response from the encoder.")
        }
        guard (200..<300).contains(http.statusCode) else {
            let detail = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw broadcastError("Broadcast failed: encoder returned HTTP \(http.statusCode)\(detail.isEmpty ? "" : ": \(detail)")")
        }
        return try parseXChainBroadcastResponse(data)
    }

    /// Fallback broadcast via litecoinspace push. Returns the txid as
    /// plain text. Throws with the server's message on failure.
    static func broadcastLitecoinspace(rawHex: String, network: PQSBNetwork) async throws -> String {
        let url = URL(string: "\(network.explorerBase)/tx")!
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("text/plain", forHTTPHeaderField: "Content-Type")
        request.setValue("Mozilla/5.0 (PQSB-LTC-Wallet/0.1)", forHTTPHeaderField: "User-Agent")
        request.httpBody = rawHex.data(using: .utf8)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let detail = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            throw broadcastError("litecoinspace push failed: HTTP \(status)\(detail.isEmpty ? "" : ": \(detail)")")
        }
        return try validatedTxid(String(data: data, encoding: .utf8) ?? "")
    }

    /// Explorer page for a transaction (opened in Safari, not in-app).
    static func explorerTxURL(txid: String, network: PQSBNetwork) -> URL {
        switch network {
        case .testnet: return URL(string: "https://blockexplorer.one/litecoin/testnet/tx/\(txid)")!
        case .mainnet: return URL(string: "https://litecoinspace.org/tx/\(txid)")!
        }
    }
}
