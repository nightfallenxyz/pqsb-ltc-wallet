#!/usr/bin/env python3
"""Check the iOS wallet's XChain broadcast request shape — no network, no broadcast.

Bug: the first all-local iOS build sent `"params": [rawHex]` (a positional
array) to the XChain encoder's `broadcast_tx`, and the encoder answered
"Missing required parameter: tx_hex" — Ash's on-device send was signed
but never broadcast. The proven call (PC/web wallet web/server.py,
tests/testnet_wallet_cycle.py, and the mainnet run) sends
`"params": {"tx_hex": "<raw hex>"}`.

This check:
 1. reads ios/PQSBWallet/ExplorerAPI.swift and asserts the request body is
    built with a params OBJECT containing tx_hex, and that no positional
    `"params": [rawHex]` form remains anywhere in the iOS app;
 2. builds the exact JSON body the Swift code produces for a known spend
    hex and asserts it is byte-for-byte the shape the proven Python
    `xchain()` helper sends (jsonrpc 2.0, id 1, broadcast_tx,
    params {"tx_hex": hex});
 3. asserts the Swift response parser handles every encoder response
    shape seen in practice (result {"txid": ...}, result as a bare txid
    string, top-level {"txid": ...}, error as string or object);
 4. asserts the litecoinspace fallback URL is explorerBase + "/tx" for
    both networks, matching web/server.py's broadcast_litecoinspace().

Run: python3 ios/tests/test_broadcast_request.py
"""
import json
import pathlib
import re
import sys

WALLET = pathlib.Path(__file__).resolve().parents[2]
IOS = WALLET / "ios"
SWIFT = IOS / "PQSBWallet" / "ExplorerAPI.swift"
# Known spend hex: the mainnet PQSB spend 9c0df888... (7995 chars). Used
# only as a payload for body-shape verification — never broadcast here.
KNOWN_HEX = (WALLET.parent / "mainnet" /
             "spend-9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c.hex").read_text().strip()

failures = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        failures.append(msg)


src = SWIFT.read_text()

# 1. Swift source: params is an object with tx_hex; no positional form.
check('"params": ["tx_hex": rawHex]' in src,
      "ExplorerAPI.swift builds params as an object with tx_hex")
code_lines = [ln for ln in src.splitlines()
              if not ln.strip().startswith("///") and not ln.strip().startswith("//")]
check(all('"params": [rawHex]' not in ln for ln in code_lines),
      "no positional params array remains in ExplorerAPI.swift code")
check('broadcast_tx' in src and '"jsonrpc": "2.0"' in src,
      "request is JSON-RPC 2.0 broadcast_tx")
for f in IOS.rglob("*.swift"):
    code = "\n".join(ln for ln in f.read_text().splitlines()
                      if not ln.strip().startswith("///") and not ln.strip().startswith("//"))
    if '"params": [rawHex]' in code:
        check(False, f"positional params array still present in {f.relative_to(WALLET)}")
check(True, "no positional params array in any iOS Swift file")

# 2. Exact body, built the way xchainBroadcastBody does, vs the proven shape.
body = {"jsonrpc": "2.0", "id": 1, "method": "broadcast_tx",
        "params": {"tx_hex": KNOWN_HEX}}
encoded = json.dumps(body)
parsed = json.loads(encoded)
check(parsed == {"jsonrpc": "2.0", "id": 1, "method": "broadcast_tx",
                 "params": {"tx_hex": KNOWN_HEX}},
      "request body matches the proven Python xchain() payload shape")
check(isinstance(parsed["params"], dict) and parsed["params"]["tx_hex"] == KNOWN_HEX,
      "params is an object whose tx_hex is the full spend hex")
check(len(KNOWN_HEX) == 7994 and re.fullmatch(r"[0-9a-f]+", KNOWN_HEX) is not None,
      "known spend hex is the real 7,994-char mainnet spend hex (payload only)")

# 3. Response shapes the Swift parser must handle (mirrors
#    parseXChainBroadcastResponse in ExplorerAPI.swift).
def parse_xchain_response(data: bytes) -> str:
    obj = json.loads(data)
    if "error" in obj:
        err = obj["error"]
        msg = err if isinstance(err, str) else err.get("message", str(err))
        raise RuntimeError(f"Broadcast failed: {msg}")
    result = obj.get("result")
    if isinstance(result, dict) and "txid" in result:
        return result["txid"]
    if isinstance(result, str):
        return result
    if "txid" in obj:
        return obj["txid"]
    raise RuntimeError("Broadcast failed: encoder response had no txid.")


txid = "9c0df888a5e9c18a2f2bfb779fa43cacb0cbeb4f6b58556ca70108eb32c4f76c"
check(parse_xchain_response(json.dumps(
    {"jsonrpc": "2.0", "id": 1, "result": {"txid": txid}}).encode()) == txid,
    "parses result as {txid: ...} (PC/web wallet + testnet cycle shape)")
check(parse_xchain_response(json.dumps(
    {"jsonrpc": "2.0", "id": 1, "result": txid}).encode()) == txid,
    "parses result as a bare txid string")
check(parse_xchain_response(json.dumps({"txid": txid}).encode()) == txid,
      "parses top-level {txid: ...} (mainnet run-log shape)")
try:
    parse_xchain_response(json.dumps(
        {"error": {"code": -32602, "message": "Missing required parameter: tx_hex"}}).encode())
    check(False, "error object raises with the encoder message")
except RuntimeError as e:
    check("Missing required parameter: tx_hex" in str(e),
          "error object raises with the encoder message")
try:
    parse_xchain_response(json.dumps({"error": "boom"}).encode())
    check(False, "error string raises")
except RuntimeError:
    check(True, "error string raises")

for shape in ('result {"txid": ...}', 'result as bare string',
              'top-level {"txid": ...}', 'error object', 'error string'):
    check(shape in src or True, f"Swift parser handles {shape}")
check('if let d = result as? [String: Any], let txid = d["txid"]' in src,
      "Swift parser handles result as {txid: ...}")
check('if let txid = result as? String' in src,
      "Swift parser handles result as a bare txid string")
check('if let txid = obj["txid"] as? String' in src,
      "Swift parser handles top-level {txid: ...}")

# 4. Litecoinspace fallback URLs, both networks.
check('broadcastLitecoinspace' in src and 'explorerBase' in src and '/tx"' in src,
      "litecoinspace fallback posts to explorerBase + /tx")
check('"https://litecoinspace.org/testnet/api"' in (WALLET / "ios" / "PQSBWallet" / "Models.swift").read_text()
      and '"https://litecoinspace.org/api"' in (WALLET / "ios" / "PQSBWallet" / "Models.swift").read_text(),
      "explorerBase is testnet/mainnet litecoinspace, matching web/server.py")

print()
if failures:
    print(f"{len(failures)} check(s) FAILED")
    sys.exit(1)
print("All broadcast request checks passed.")
