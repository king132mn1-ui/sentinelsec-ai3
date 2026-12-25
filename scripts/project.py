#!/usr/bin/env python3
"""Cross-platform setup, test, and local dashboard helper."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import venv
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".venv"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def run(args: list[str]) -> int:
    return subprocess.run(args, cwd=ROOT, check=False).returncode


def setup() -> int:
    if not PYTHON.exists():
        print(f"Creating virtual environment: {ENV}")
        venv.EnvBuilder(with_pip=True).create(ENV)
    return run([str(PYTHON), "-m", "pip", "install", "-e", ".[dev]"])


def test() -> int:
    try:
        result = subprocess.run([str(PYTHON), "-m", "pytest", "-q"], cwd=ROOT, text=True, errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        print(result.stdout, end="")
        status = "passed" if result.returncode == 0 else "failed"
        message = f"pytest exit code {result.returncode}"
        return_code = result.returncode
    except OSError as exc:
        status = "failed"
        message = f"pytest could not start ({type(exc).__name__})"
        return_code = 2
    target = ROOT / "data" / "test_status.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".json.tmp")
    temporary.write_text(json.dumps({"status": status, "updated_at": datetime.now(timezone.utc).isoformat(), "message": message}, indent=2) + "\n", encoding="utf-8")
    temporary.replace(target)
    return return_code


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelSec cross-platform project helper")
    parser.add_argument("command", choices=("setup", "test", "dashboard", "compile"))
    parser.add_argument("--host", default="127.0.0.1", help="loopback address only")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    if args.command == "setup":
        return setup()
    if not PYTHON.exists():
        print("Virtual environment missing; run: python scripts/project.py setup", file=sys.stderr)
        return 2
    if args.command == "test":
        return test()
    if args.command == "compile":
        return run([str(PYTHON), "-m", "compileall", "-q", "src", "tests"])
    return run([str(PYTHON), "-m", "sentinelsec.dashboard", "--root", str(ROOT), "--host", args.host, "--port", str(args.port)])


if __name__ == "__main__":
    raise SystemExit(main())
