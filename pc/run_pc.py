"""PC launcher: starts the same wallet server on localhost only and
opens the system browser to it. The PC app IS the web app, running locally
— one codebase, no drift. Secrets stay on this machine.

The wallet API requires a token (see web/server.py). The launcher
computes the same token the server derives from PQSB_WALLET_PASSWORD
(SHA-256 of "pqsb-api-token-v1:" + password) and opens the browser
with ?token=<token>, so the UI can call the API. In demo mode the
token is derived from "demo".

Run:  python3 pc/run_pc.py
"""
import hashlib
import os
import subprocess
import sys
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = HERE.parent / "web" / "server.py"
PORT = int(os.environ.get("PQSB_WALLET_PORT", "8765"))

# Prefer the wallet venv's Python (it has `cryptography` for the
# AES-256-GCM vault store); fall back to the current interpreter.
# vault_store.py also adds .venv to sys.path if needed, so either works.
VENV_PY = HERE.parent / ".venv" / "bin" / "python"
PY = str(VENV_PY) if VENV_PY.exists() else sys.executable


def api_token() -> str:
    """Same derivation as web/server.py:api_token()."""
    password = os.environ.get("PQSB_WALLET_PASSWORD") or (
        "demo" if os.environ.get("PQSB_WALLET_DEMO") == "1" else "")
    return hashlib.sha256(
        b"pqsb-api-token-v1:" + password.encode()).hexdigest()


if __name__ == "__main__":
    proc = subprocess.Popen([PY, str(SERVER),
                             "--host", "127.0.0.1", "--port", str(PORT)])
    try:
        webbrowser.open(f"http://127.0.0.1:{PORT}/?token={api_token()}")
        print(f"PQSB wallet running at http://127.0.0.1:{PORT}/ — press Ctrl+C to stop.")
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
