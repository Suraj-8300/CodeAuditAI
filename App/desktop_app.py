"""
desktop_app.py
--------------
Cross-platform desktop launcher for CodeAuditAI (Windows & Linux).
Starts the local FastAPI server on a free localhost port and opens a native window.
"""

import socket
import threading
import time
import webbrowser
import uvicorn

from app.main import app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main():
    port = _find_free_port()
    url = f"http://127.0.0.1:{port}"

    server_thread = threading.Thread(
        target=uvicorn.run,
        args=(app,),
        kwargs={"host": "127.0.0.1", "port": port, "log_level": "warning"},
        daemon=True,
    )
    server_thread.start()
    time.sleep(1.2)

    try:
        import webview  # type: ignore

        webview.create_window("CodeAuditAI Desktop", url, width=1220, height=820)
        webview.start()
    except ImportError:
        print(f"CodeAuditAI Desktop running at {url}")
        webbrowser.open(url)
        server_thread.join()


if __name__ == "__main__":
    main()
