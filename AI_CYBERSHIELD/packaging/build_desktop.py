"""Pure-Python desktop packaging helper for Windows/Linux using PyInstaller."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path


def build_desktop_executable(onefile: bool = True) -> int:
    if shutil.which("pyinstaller") is None:
        print("PyInstaller is not installed. Install with: pip install pyinstaller", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parent.parent
    entry = root / "main.py"
    cmd = [
        "pyinstaller",
        "--name",
        "AI_CyberShield",
        "--windowed",
        "--noconfirm",
    ]
    if onefile:
        cmd.append("--onefile")
    cmd.append(str(entry))

    result = subprocess.run(cmd, cwd=str(root), check=False)
    return int(result.returncode)


if __name__ == "__main__":
    raise SystemExit(build_desktop_executable())
