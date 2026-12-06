// Reproduction harness for the Dec 6 2026 solve-completion crash.
// Copies ExplorerAPI.txid(ofRawHex:) verbatim in its OLD (pre-fix) and
// NEW (fixed) forms, plus Data(hex:) from Models.swift, and runs them
// against the real mainnet PQSB spend hex (9c0df888…).
//
// Usage: swiftc -O txid_repro.swift -o txid_repro
//   ./txid_repro old <hexfile>   -> traps (EXC_BREAKPOINT equivalent:
//                                  Fatal error: Index out of bounds)
//   ./txid_repro new <hexfile>   -> prints the txid, must equal
//                                  9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c
import Foundation

// --- SHA-256 (pure Swift, so the harness needs no CryptoKit) ---
struct SHA256 {
    static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]
    static func hash(_ data: Data) -> Data {
        var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        var msg = [UInt8](data)
        let bitLen = UInt64(msg.count) * 8
        msg.append(0x80)
        while msg.count % 64 != 56 { msg.append(0) }
        for i in (0..<8).reversed() { msg.append(UInt8((bitLen >> (8 * i)) & 0xff)) }
        for chunkStart in stride(from: 0, to: msg.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 64)
            for i in 0..<16 {
                w[i] = (UInt32(msg[chunkStart + 4 * i]) << 24) | (UInt32(msg[chunkStart + 4 * i + 1]) << 16)
                    | (UInt32(msg[chunkStart + 4 * i + 2]) << 8) | UInt32(msg[chunkStart + 4 * i + 3])
            }
            for i in 16..<64 {
                let s0 = w[i - 15].rotateRight(7) ^ w[i - 15].rotateRight(18) ^ (w[i - 15] >> 3)
                let s1 = w[i - 2].rotateRight(17) ^ w[i - 2].rotateRight(19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var (a, b, c, d, e, f, g, hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7])
            for i in 0..<64 {
                let s1 = e.rotateRight(6) ^ e.rotateRight(11) ^ e.rotateRight(25)
                let ch = (e & f) ^ (~e & g)
                let t1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = a.rotateRight(2) ^ a.rotateRight(13) ^ a.rotateRight(22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let t2 = s0 &+ maj
                hh = g; g = f; f = e; e = d &+ t1; d = c; c = b; b = a; a = t1 &+ t2
            }
            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
            h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
        }
        var out = Data()
        for v in h { out.append(UInt8((v >> 24) & 0xff)); out.append(UInt8((v >> 16) & 0xff)); out.append(UInt8((v >> 8) & 0xff)); out.append(UInt8(v & 0xff)) }
        return out
    }
}

extension UInt32 {
    func rotateRight(_ n: Int) -> UInt32 { (self >> n) | (self << (32 - n)) }
}

extension Data {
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
}

func encodeVarInt(_ v: UInt64) -> [UInt8] {
    if v < 0xfd { return [UInt8(v)] }
    if v <= 0xffff { return [0xfd, UInt8(v & 0xff), UInt8((v >> 8) & 0xff)] }
    if v <= 0xffff_ffff {
        return [0xfe, UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 24) & 0xff)]
    }
    var out: [UInt8] = [0xff]
    for i in 0..<8 { out.append(UInt8((v >> (8 * i)) & 0xff)) }
    return out
}

// OLD (pre-fix, as shipped in dd3115e): readVarInt subscripts the slice.
func txidOld(ofRawHex rawHex: String) -> String? {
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
        return raw[offset..<(offset + n)]
    }
    func readVarInt() -> UInt64? {
        guard let first = readByte() else { return nil }
        switch first {
        case 0xfd:
            guard let b = readBytes(2) else { return nil }
            return UInt64(b[0]) | (UInt64(b[1]) << 8)
        case 0xfe:
            guard let b = readBytes(4) else { return nil }
            return UInt64(b[0]) | (UInt64(b[1]) << 8) | (UInt64(b[2]) << 16) | (UInt64(b[3]) << 24)
        case 0xff:
            guard let b = readBytes(8) else { return nil }
            var v: UInt64 = 0
            for i in 0..<8 { v |= UInt64(b[i]) << (8 * i) }
            return v
        default:
            return UInt64(first)
        }
    }
    guard let version = readBytes(4) else { return nil }
    var preimage = Data(version)
    var isSegwit = false
    if raw.count > offset + 1, raw[offset] == 0x00, raw[offset + 1] != 0x00 {
        isSegwit = true
        offset += 2
    }
    guard let vinCount = readVarInt() else { return nil }
    preimage.append(contentsOf: encodeVarInt(vinCount))
    for _ in 0..<vinCount {
        guard let prevTxid = readBytes(32), let vout = readBytes(4),
              let scriptLen = readVarInt(),
              scriptLen <= UInt64(raw.count),
              let script = readBytes(Int(scriptLen)),
              let sequence = readBytes(4) else { return nil }
        preimage.append(prevTxid)
        preimage.append(vout)
        preimage.append(contentsOf: encodeVarInt(scriptLen))
        preimage.append(script)
        preimage.append(sequence)
    }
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
    guard let locktime = readBytes(4) else { return nil }
    preimage.append(locktime)
    guard offset == raw.count else { return nil }
    let first = SHA256.hash(preimage)
    let hash = SHA256.hash(first)
    return Data(hash).reversed().map { String(format: "%02x", $0) }.joined()
}

// NEW (fixed): varints read byte by byte; readBytes returns a copy.
func txidNew(ofRawHex rawHex: String) -> String? {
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
        return Data(raw[offset..<(offset + n)])
    }
    func readVarInt() -> UInt64? {
        guard let first = readByte() else { return nil }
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
    guard let version = readBytes(4) else { return nil }
    var preimage = Data(version)
    var isSegwit = false
    if raw.count > offset + 1, raw[offset] == 0x00, raw[offset + 1] != 0x00 {
        isSegwit = true
        offset += 2
    }
    guard let vinCount = readVarInt() else { return nil }
    preimage.append(contentsOf: encodeVarInt(vinCount))
    for _ in 0..<vinCount {
        guard let prevTxid = readBytes(32), let vout = readBytes(4),
              let scriptLen = readVarInt(),
              scriptLen <= UInt64(raw.count),
              let script = readBytes(Int(scriptLen)),
              let sequence = readBytes(4) else { return nil }
        preimage.append(prevTxid)
        preimage.append(vout)
        preimage.append(contentsOf: encodeVarInt(scriptLen))
        preimage.append(script)
        preimage.append(sequence)
    }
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
    guard let locktime = readBytes(4) else { return nil }
    preimage.append(locktime)
    guard offset == raw.count else { return nil }
    let first = SHA256.hash(preimage)
    let hash = SHA256.hash(first)
    return Data(hash).reversed().map { String(format: "%02x", $0) }.joined()
}

let args = CommandLine.arguments
guard args.count == 3, let hex = try? String(contentsOfFile: args[2], encoding: .utf8) else {
    fputs("usage: txid_repro <old|new> <hexfile>\n", stderr)
    exit(2)
}
let trimmed = hex.trimmingCharacters(in: .whitespacesAndNewlines)
if args[1] == "old" {
    print(txidOld(ofRawHex: trimmed) ?? "nil")
} else {
    print(txidNew(ofRawHex: trimmed) ?? "nil")
}
