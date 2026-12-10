"""PyInstaller build script for CodeAuditAI Desktop (Windows .exe & Linux binary)."""

import os
import platform
import subprocess
import sys


def build():
    sep = ";" if platform.system() == "Windows" else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--onefile",
        "--windowed",
        "--name",
        "CodeAuditAI",
        f"--add-data=app/static{sep}app/static",
        "desktop_app.py",
    ]
    print("Running:", " ".join(cmd))
    subprocess.check_call(cmd, cwd=os.path.dirname(os.path.abspath(__file__)))


if __name__ == "__main__":
    build()
