"""One-command bootstrapper for AI CyberShield (Python Desktop).

Automatically creates a virtual environment, installs dependencies from
requirements.txt on first run, and launches the Kivy GUI.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / ".venv"
REQ_FILE = ROOT / "requirements.txt"
MARKER = VENV_DIR / ".deps_installed"


def _venv_python() -> Path:
    if os.name == "nt":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def ensure_and_launch() -> int:
    py = _venv_python()
    if not py.exists():
        print("[AI CyberShield] Creating local virtual environment...")
        subprocess.run([sys.executable, "-m", "venv", str(VENV_DIR)], check=True)

    if not MARKER.exists():
        print("[AI CyberShield] Installing requirements automatically...")
        subprocess.run([str(py), "-m", "pip", "install", "--upgrade", "pip"], check=True)
        subprocess.run([str(py), "-m", "pip", "install", "-r", str(REQ_FILE)], check=True)
        MARKER.write_text("ok\n", encoding="utf-8")

    print("[AI CyberShield] Launching Kivy GUI...")
    return subprocess.run([str(py), str(ROOT / "main.py")], cwd=str(ROOT), check=False).returncode


if __name__ == "__main__":
    raise SystemExit(ensure_and_launch())
