"""PC launcher: starts the same wallet server on localhost only and
opens the system browser to it. The PC app IS the web app, running locally
— one codebase, no drift. Secrets stay on this machine.

Run:  python3 pc/run_pc.py
"""
import os
import subprocess
import sys
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = HERE.parent / "web" / "server.py"
PORT = int(os.environ.get("PQSB_WALLET_PORT", "8765"))

if __name__ == "__main__":
    proc = subprocess.Popen([sys.executable, str(SERVER),
                             "--host", "127.0.0.1", "--port", str(PORT)])
    try:
        webbrowser.open(f"http://127.0.0.1:{PORT}/")
        print(f"PQSB wallet running at http://127.0.0.1:{PORT}/ — press Ctrl+C to stop.")
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
