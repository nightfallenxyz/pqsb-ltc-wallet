import Foundation
import CryptoKit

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

    // MARK: - Transaction id of a signed raw transaction
    //
    // The txid is the double-SHA256 of the transaction WITHOUT its
    // witness, in display (reversed) order. The app computes it from
    // the signed raw hex BEFORE broadcasting, and stores it on the
    // change vault as pendingFundingTxid — so a change vault can be
    // reconciled against the chain even if the broadcast call itself
    // throws or the app is killed right after broadcasting. Verified
    // against the real spend hexes on disk (see
    // ios/tests/test_change_vault_persistence.py).
    static func txid(ofRawHex rawHex: String) -> String? {
        guard let raw = Data(hex: rawHex), raw.count > 10 else { return nil }
        var offset = 0
        func readByte() -> UInt8? {
            guard offset < raw.count else { return nil }
            defer { offset += 1 }
            return raw[offset]
        }
        func readBytes(_ n: Int) -> Data? {
            guard offset + n <= raw.count else { return nil }
            defer { offset += n }
            // A Range subscript on Data returns a SLICE whose startIndex
            // is `offset`, not 0 — subscripting such a slice at 0 traps
            // ("Index out of bounds") even though the slice is non-empty.
            // Return a fresh zero-based copy so no caller can ever
            // subscript it at a wrong index. This was the Dec 6
            // solve-completion crash (EXC_BREAKPOINT in
            // Data._Representation.subscript.getter): readVarInt
            // subscripted a 2-byte slice at index 0, and the slice
            // started at byte 2006 of a real PQSB spend (the 1,985-byte
            // witness script's 0xfd length varint).
            return Data(raw[offset..<(offset + n)])
        }
        func readVarInt() -> UInt64? {
            guard let first = readByte() else { return nil }
            // Read the multi-byte forms one byte at a time through
            // readByte() — never subscript a Data slice. The old code
            // subscripted the slice returned by readBytes at 0, 1, 2…
            // and trapped on the first 0xfd/0xfe/0xff varint past the
            // start of the transaction (in a PQSB spend that is the
            // witness script length), killing the send after the solve
            // with no broadcast.
            switch first {
            case 0xfd:
                guard let lo = readByte(), let hi = readByte() else { return nil }
                return UInt64(lo) | (UInt64(hi) << 8)
            case 0xfe:
                guard let b0 = readByte(), let b1 = readByte(),
                      let b2 = readByte(), let b3 = readByte() else { return nil }
                return UInt64(b0) | (UInt64(b1) << 8) | (UInt64(b2) << 16) | (UInt64(b3) << 24)
            case 0xff:
                var v: UInt64 = 0
                for i in 0..<8 {
                    guard let b = readByte() else { return nil }
                    v |= UInt64(b) << (8 * i)
                }
                return v
            default:
                return UInt64(first)
            }
        }
        // version (4 bytes) — part of the txid preimage.
        guard let version = readBytes(4) else { return nil }
        var preimage = Data(version)
        // SegWit marker 0x00 + flag: NOT part of the txid preimage.
        var isSegwit = false
        if raw.count > offset + 1, raw[offset] == 0x00, raw[offset + 1] != 0x00 {
            isSegwit = true
            offset += 2
        }
        // Inputs.
        guard let vinCount = readVarInt() else { return nil }
        preimage.append(contentsOf: encodeVarInt(vinCount))
        for _ in 0..<vinCount {
            guard let prevTxid = readBytes(32), let vout = readBytes(4),
                  let scriptLen = readVarInt(),
                  // A varint can in theory encode a value over
                  // Int.max; converting it with Int() would trap and
                  // crash the app. Bound it first — a length that
                  // cannot fit in the remaining bytes is not a
                  // transaction anyway.
                  scriptLen <= UInt64(raw.count),
                  let script = readBytes(Int(scriptLen)),
                  let sequence = readBytes(4) else { return nil }
            preimage.append(prevTxid)
            preimage.append(vout)
            preimage.append(contentsOf: encodeVarInt(scriptLen))
            preimage.append(script)
            preimage.append(sequence)
        }
        // Outputs.
        guard let voutCount = readVarInt() else { return nil }
        preimage.append(contentsOf: encodeVarInt(voutCount))
        for _ in 0..<voutCount {
            guard let value = readBytes(8),
                  let scriptLen = readVarInt(),
                  scriptLen <= UInt64(raw.count),
                  let script = readBytes(Int(scriptLen)) else { return nil }
            preimage.append(value)
            preimage.append(contentsOf: encodeVarInt(scriptLen))
            preimage.append(script)
        }
        // Witness (segwit only): skipped — not part of the txid.
        if isSegwit {
            for _ in 0..<vinCount {
                guard let itemCount = readVarInt() else { return nil }
                for _ in 0..<itemCount {
                    guard let len = readVarInt(),
                          len <= UInt64(raw.count),
                          readBytes(Int(len)) != nil else { return nil }
                }
            }
        }
        // Locktime (4 bytes) — part of the txid preimage.
        guard let locktime = readBytes(4) else { return nil }
        preimage.append(locktime)
        guard offset == raw.count else { return nil }
        let first = SHA256.hash(data: preimage)
        let hash = SHA256.hash(data: Data(first))
        return Data(hash).reversed().map { String(format: "%02x", $0) }.joined()
    }

    private static func encodeVarInt(_ v: UInt64) -> [UInt8] {
        if v < 0xfd { return [UInt8(v)] }
        if v <= 0xffff { return [0xfd, UInt8(v & 0xff), UInt8((v >> 8) & 0xff)] }
        if v <= 0xffff_ffff {
            return [0xfe, UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 24) & 0xff)]
        }
        var out: [UInt8] = [0xff]
        for i in 0..<8 { out.append(UInt8((v >> (8 * i)) & 0xff)) }
        return out
    }

    // MARK: - Fetch one transaction (for change-vault reconciliation)

    struct TxVout: Decodable {
        var scriptpubkey_address: String?
        var scriptpubkey_type: String?
        var value: Int64?
    }

    struct TxInfo: Decodable {
        var txid: String
        var vout: [TxVout]
        var status: TxStatus?
        struct TxStatus: Decodable { var confirmed: Bool? }
    }

    /// Fetch a transaction's outputs, or nil when the explorer has no
    /// such transaction (404 — it never broadcast, or has not reached
    /// this explorer yet). Other failures throw. The distinction
    /// matters: a 404 must never be treated as "the spend did not
    /// happen" on its own (see Vault.pendingFundingTxid), but it is
    /// the signal — combined with the parent UTXO still being unspent
    /// — that the spend definitively never went out.
    static func fetchTx(txid: String, network: PQSBNetwork) async throws -> TxInfo? {
        let url = URL(string: "\(network.explorerBase)/tx/\(txid)")!
        var request = URLRequest(url: url)
        request.setValue("PQSBWallet/0.1 (Litecoin PQSB wallet)", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        if http.statusCode == 404 { return nil }
        guard (200..<300).contains(http.statusCode) else { throw URLError(.badServerResponse) }
        return try JSONDecoder().decode(TxInfo.self, from: data)
    }

    /// Explorer page for a transaction (opened in Safari, not in-app).
    static func explorerTxURL(txid: String, network: PQSBNetwork) -> URL {
        switch network {
        case .testnet: return URL(string: "https://blockexplorer.one/litecoin/testnet/tx/\(txid)")!
        case .mainnet: return URL(string: "https://litecoinspace.org/tx/\(txid)")!
        }
    }
}
