"""SafeLink Windows desktop launcher (PyWebView + local Flask backend)."""
from __future__ import annotations
import os, sys, socket, threading, time
from pathlib import Path

APP_NAME = "SafeLink"
if getattr(sys, "frozen", False):
    data_root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / APP_NAME
else:
    data_root = Path(__file__).resolve().parent / "user_data"
data_root.mkdir(parents=True, exist_ok=True)
os.environ["SAFELINK_DB_PATH"] = str(data_root / "safelink.db")
os.environ["SAFELINK_HOST"] = "127.0.0.1"
os.environ["FLASK_DEBUG"] = "0"

from werkzeug.serving import make_server
from app import create_app


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main() -> None:
    try:
        import webview
    except ImportError as exc:
        raise SystemExit("PyWebView is missing. Run: pip install -r requirements-desktop.txt") from exc

    port = free_port()
    server = make_server("127.0.0.1", port, create_app({"DATABASE": str(data_root / "safelink.db")}), threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/"
    try:
        webview.create_window("SafeLink — Smart Phishing Detector", url, width=1440, height=920,
                              min_size=(980, 680), background_color="#070d1b")
        webview.start()
    finally:
        server.shutdown()

if __name__ == "__main__":
    main()
