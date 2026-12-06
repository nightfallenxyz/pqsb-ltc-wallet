# Real-Swift reproduction of the Dec 6 2026 solve-completion crash

`txid_repro.swift` copies `ExplorerAPI.txid(ofRawHex:)` verbatim in its
OLD (pre-fix) and NEW (fixed) forms and runs them against the real
mainnet PQSB spend hex. It needs a Swift toolchain (swiftc) — Linux
Swift works; download from https://www.swift.org/download/ (the
6.1.2 Ubuntu 24.04 toolchain was used) — because the bug is
Swift-specific: Python slices are zero-based, so a Python mirror
cannot trap the way Swift does.

Build and run (from this directory):

    swiftc -O txid_repro.swift -o txid_repro
    ./txid_repro old  ~/workspace/pqsb-ltc/mainnet/spend-9c0df888....hex
    ./txid_repro new  ~/workspace/pqsb-ltc/mainnet/spend-9c0df888....hex

Expected results (verified 2026-12-06):
- `old` traps: Swift runtime aborts in
  `Data._Representation.subscript.getter` — the same symbol as frame 0
  of Ash's on-device crash log (incident
  300866DD-AC8C-4159-A2C7-1501AC83D77F). Registers at the trap:
  rax = 2006 (the slice's startIndex), rsi = 0 (the index), rbp = 0xfd
  (the varint marker). On Linux x86_64 the trap is SIGILL (exit 132);
  on the iPhone it was EXC_BREAKPOINT / SIGTRAP — the same Swift
  trap instruction.
- `new` prints `9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c`
  and exits 0. It also returns `8dd05c8f…` for the testnet spend hex.

The Python regression test `test_txid_slice_trap.py` in this directory
covers the same ground in Python (mirror + source invariants); this
Swift file is the authoritative reproduction.
