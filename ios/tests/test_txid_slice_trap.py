#!/usr/bin/env python3
"""Regression test: Dec 6 2026 solve-completion crash (EXC_BREAKPOINT /
SIGTRAP in Data._Representation.subscript.getter).

Root cause (proven from Ash's on-device crash log, incident
300866DD-AC8C-4159-A2C7-1501AC83D77F, 2026-12-06 15:43 EST, build
dd3115e, binary UUID d2348146-b86b-3c71-a043-c401d00c58bd):
`ExplorerAPI.txid(ofRawHex:)` — called from ContentView.executeSend
*after* the solve and sign, *before* broadcast, to record the change
vault's pendingFundingTxid — trapped in `Data[0]`.

Why: `readBytes(n)` returned `raw[offset..<(offset+n)]`, a Swift Data
SLICE whose startIndex is `offset`, not 0. `readVarInt` then
subscripted that slice at `b[0]`, `b[1]`, … — which traps in Swift
whenever the slice does not start at 0, even though it is non-empty.
A real PQSB spend parses fine until the LAST witness item (the
1,985-byte script): its length varint starts 0xfd, so `readBytes(2)`
returned a 2-byte slice starting at byte 2006 of the mainnet spend
(9c0df888…), and `b[0]` trapped. The send died after the ~3s signing
freeze with no broadcast — exactly what Ash saw. The crash was
introduced in 31da544, which first called txid() in the send path;
the earlier successful level-80 send (c7a93c1d…) predates it.

The Python mirror below cannot trap the way Swift does (Python
slices are zero-based), so this file also models Swift slice
semantics explicitly and asserts the Swift source no longer
subscripts a slice. A real-Swift reproduction (swiftc) is the
authoritative check; see the note at the bottom.

Fix (ExplorerAPI.swift): readVarInt reads multi-byte varints one
byte at a time through readByte() — no slice is ever subscripted —
and readBytes returns a fresh zero-based `Data(...)` copy.
"""
import hashlib
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
SWIFT = HERE.parent / "PQSBWallet" / "ExplorerAPI.swift"

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def report(name):
    print()
    if failures:
        print(f"{len(failures)} FAILURES: {failures}")
        sys.exit(1)
    print(f"ALL CHECKS PASS ({name})")


# ---------------------------------------------------------------- Swift
# Minimal model of Swift Data-slice indexing: a slice keeps the
# original startIndex, so subscripting it at 0 traps unless it
# starts at 0.
class SwiftDataSlice:
    def __init__(self, data, start, end):
        self._data = data
        self.start = start
        self.end = end

    def __getitem__(self, i):
        if not (self.start <= i < self.end):
            raise IndexError(
                f"Fatal error: Index out of bounds (slice startIndex={self.start}, index={i})"
            )
        return self._data[i]


def test_swift_slice_semantics():
    """The exact mechanism of the crash, modelled: a 2-byte slice
    starting at byte 2006, subscripted at 0, traps."""
    raw = bytes(range(256)) * 20
    b = SwiftDataSlice(raw, 2006, 2008)
    try:
        _ = b[0]
        check("slice at 2006 subscripted at 0 traps (Swift semantics)", False, "no trap")
    except IndexError:
        check("slice at 2006 subscripted at 0 traps (Swift semantics)", True)
    # A zero-based copy does not trap.
    copy = bytes(raw[2006:2008])
    check("zero-based copy subscripted at 0 works", copy[0] == raw[2006])


# ---------------------------------------------------------------- mirror
# Python mirror of the FIXED txid(ofRawHex:) — varints read byte by
# byte, never by slicing then subscripting. Must return the known
# txids for both real PQSB spends and None (never raise) for
# malformed input.
def txid_of_raw_hex(raw_hex):
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return None
    if len(raw) <= 10:
        return None
    off = 0

    def read_byte():
        nonlocal off
        if off >= len(raw):
            return None
        b = raw[off]
        off += 1
        return b

    def read_bytes(n):
        nonlocal off
        if off + n > len(raw):
            return None
        b = bytes(raw[off:off + n])  # zero-based copy, like the fix
        off += n
        return b

    def read_varint():
        first = read_byte()
        if first is None:
            return None
        if first == 0xFD:
            lo = read_byte()
            hi = read_byte()
            if lo is None or hi is None:
                return None
            return lo | (hi << 8)
        if first == 0xFE:
            bs = [read_byte() for _ in range(4)]
            if any(x is None for x in bs):
                return None
            return sum(x << (8 * i) for i, x in enumerate(bs))
        if first == 0xFF:
            bs = [read_byte() for _ in range(8)]
            if any(x is None for x in bs):
                return None
            return sum(x << (8 * i) for i, x in enumerate(bs))
        return first

    def encode_varint(v):
        if v < 0xFD:
            return bytes([v])
        if v <= 0xFFFF:
            return bytes([0xFD, v & 0xFF, (v >> 8) & 0xFF])
        if v <= 0xFFFFFFFF:
            return bytes([0xFE] + [(v >> (8 * i)) & 0xFF for i in range(4)])
        return bytes([0xFF] + [(v >> (8 * i)) & 0xFF for i in range(8)])

    version = read_bytes(4)
    if version is None:
        return None
    preimage = bytearray(version)
    is_segwit = False
    if len(raw) > off + 1 and raw[off] == 0x00 and raw[off + 1] != 0x00:
        is_segwit = True
        off += 2
    vin = read_varint()
    if vin is None:
        return None
    preimage += encode_varint(vin)
    for _ in range(vin):
        prev = read_bytes(32)
        vout = read_bytes(4)
        sl = read_varint()
        if prev is None or vout is None or sl is None or sl > len(raw):
            return None
        script = read_bytes(sl)
        seq = read_bytes(4)
        if script is None or seq is None:
            return None
        preimage += prev + vout + encode_varint(sl) + script + seq
    vout_n = read_varint()
    if vout_n is None:
        return None
    preimage += encode_varint(vout_n)
    for _ in range(vout_n):
        value = read_bytes(8)
        sl = read_varint()
        if value is None or sl is None or sl > len(raw):
            return None
        script = read_bytes(sl)
        if script is None:
            return None
        preimage += value + encode_varint(sl) + script
    if is_segwit:
        for _ in range(vin):
            items = read_varint()
            if items is None:
                return None
            for _ in range(items):
                ln = read_varint()
                if ln is None or ln > len(raw):
                    return None
                if read_bytes(ln) is None:
                    return None
    locktime = read_bytes(4)
    if locktime is None or off != len(raw):
        return None
    preimage += locktime
    h = hashlib.sha256(hashlib.sha256(bytes(preimage)).digest()).digest()
    return h[::-1].hex()


def test_txid_real_spends():
    home = pathlib.Path.home()
    for path, want in [
        (home / "workspace/pqsb-ltc/mainnet/spend-9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c.hex",
         "9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c"),
        (home / "workspace/pqsb-ltc/testnet/spend-8dd05c8fd9ce47b1681fb9a55e2bd37042e98906a5f0915ada506a0487dff2a0.hex",
         "8dd05c8fd9ce47b1681fb9a55e2bd37042e98906a5f0915ada506a0487dff2a0"),
    ]:
        if not path.exists():
            print(f"SKIP txid {path.name} (hex file not present)")
            continue
        got = txid_of_raw_hex(path.read_text().strip())
        check(f"txid {want[:8]}… from raw hex (0xfd witness varint)", got == want, f"got {got}")


def test_txid_malformed_never_traps():
    cases = {
        "empty hex": "",
        "odd hex": "abc",
        "non-hex": "zz" * 20,
        "too short": "01000000",
        "truncated after version": "01000000" + "00" * 6,
        "truncated mid-witness": None,  # filled below
        "trailing bytes": None,  # filled below
        "0xfd varint cut off": None,  # filled below
        "0xff varint cut off": None,  # filled below
    }
    main = pathlib.Path.home() / "workspace/pqsb-ltc/mainnet/spend-9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c.hex"
    if main.exists():
        hx = main.read_text().strip()
        raw = bytes.fromhex(hx)
        cases["truncated mid-witness"] = raw[:2500].hex()
        cases["trailing bytes"] = (raw + b"\x00").hex()
        # witness script length varint starts at byte 2006 (0xfd c1 07);
        # cut the tx right after the 0xfd byte.
        cases["0xfd varint cut off"] = raw[:2007].hex()
        cases["0xff varint cut off"] = (raw[:2006] + bytes([0xFF, 0x01, 0x02])).hex()
    for name, hx in cases.items():
        if hx is None:
            continue
        try:
            got = txid_of_raw_hex(hx)
        except Exception as e:  # noqa: BLE001 - a trap here is the bug
            check(f"malformed input '{name}' returns None, never traps", False, repr(e))
            continue
        check(f"malformed input '{name}' returns None, never traps", got is None, f"got {got}")


# ---------------------------------------------------------------- source
def test_swift_source_has_no_slice_subscript():
    src = SWIFT.read_text()
    start = src.find("func readVarInt()")
    end = src.find("// version (4 bytes)", start)
    check("readVarInt exists in ExplorerAPI.swift", start != -1 and end != -1)
    if start != -1 and end != -1:
        body = src[start:end]
        for pat in (r"\bb\[0\]", r"\bb\[1\]", r"\bb\[2\]", r"\bb\[3\]", r"\bb\[i\]"):
            check(f"readVarInt does not subscript a slice ({pat})", re.search(pat, body) is None)
        check("readVarInt reads multi-byte varints via readByte()",
              "readByte()" in body and body.count("readByte()") >= 5)
    check("readBytes returns a zero-based Data copy",
          "return Data(raw[offset..<(offset + n)])" in src)
    check("readBytes no longer returns a bare slice",
          "return raw[offset..<(offset + n)]" not in src)


def main():
    test_swift_slice_semantics()
    test_txid_real_spends()
    test_txid_malformed_never_traps()
    test_swift_source_has_no_slice_subscript()
    report("test_txid_slice_trap")


if __name__ == "__main__":
    main()
