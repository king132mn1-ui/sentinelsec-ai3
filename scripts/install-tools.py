#!/usr/bin/env python3
"""Install only tool releases verified for Linux ARM64; never fetch unverified binaries."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

SOLC_VERSION = "0.8.31"
SOLC_PATH = "solc-linux-arm64-v0.8.31+commit.fd3a2265"
SOLC_SHA256 = "acf358d82da7db033debb2f4db11e1c9cfcb02b0cb5b5ddbb9635ad817b41bdd"
ECHIDNA_VERSION = "v2.4.0"
ECHIDNA_ASSET = "echidna-2.4.0-aarch64-linux.tar.gz"
BIN_DIR = Path.home() / ".local" / "bin"


def output(command: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        result = subprocess.run(command, text=True, errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


def verified(name: str, command: list[str], expected: str) -> bool:
    code, text = output(command)
    good = code == 0 and expected in text
    print(f"{name}: {'verified' if good else 'not verified'}" + (f" — {text.splitlines()[0][:180]}" if text else ""))
    return good


def download(url: str, timeout: int = 90) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "SentinelSec-tool-installer/1"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def install_slither() -> bool:
    if verified("Slither", ["slither", "--version"], "0.11.6"):
        return True
    uv = shutil.which("uv")
    if not uv:
        print("Slither: skipped; install uv from its official source first.")
        return False
    code, text = output([uv, "tool", "install", "--python", sys.executable, "slither-analyzer==0.11.6"])
    print("Slither: " + ("installed" if code == 0 else f"install failed ({text[-250:]})"))
    return code == 0


def install_solc() -> bool:
    if verified("solc", ["solc", "--version"], SOLC_VERSION):
        return True
    try:
        data = download(f"https://raw.githubusercontent.com/argotorg/solc-bin/gh-pages/linux-arm64/{SOLC_PATH}")
    except Exception as exc:
        print(f"solc: download failed ({type(exc).__name__})")
        return False
    digest = hashlib.sha256(data).hexdigest()
    if digest != SOLC_SHA256:
        print("solc: SHA-256 mismatch; refusing installation")
        return False
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    target = BIN_DIR / "solc"
    temp = target.with_suffix(".tmp")
    temp.write_bytes(data)
    temp.chmod(0o755)
    temp.replace(target)
    print(f"solc: installed {SOLC_VERSION}; SHA-256 verified")
    return True


def install_echidna() -> bool:
    if verified("Echidna", ["echidna-test", "--version"], "2.4.0"):
        return True
    try:
        api = f"https://api.github.com/repos/crytic/echidna/releases/tags/{ECHIDNA_VERSION}"
        release = json.loads(download(api, 20))
        asset = next(item for item in release.get("assets", []) if item.get("name") == ECHIDNA_ASSET)
        expected = asset.get("digest", "")
        if not expected.startswith("sha256:"):
            print("Echidna: release digest unavailable; refusing installation")
            return False
        data = download(asset["browser_download_url"])
        if "sha256:" + hashlib.sha256(data).hexdigest() != expected:
            print("Echidna: SHA-256 mismatch; refusing installation")
            return False
        with tarfile.open(fileobj=__import__("io").BytesIO(data), mode="r:gz") as archive:
            members = [item for item in archive.getmembers() if item.name == "echidna" and item.isfile()]
            if len(members) != 1:
                print("Echidna: unexpected archive layout; refusing installation")
                return False
            stream = archive.extractfile(members[0])
            if stream is None:
                return False
            binary = stream.read()
        BIN_DIR.mkdir(parents=True, exist_ok=True)
        target = BIN_DIR / "echidna-test"
        temp = target.with_suffix(".tmp")
        temp.write_bytes(binary)
        temp.chmod(0o755)
        temp.replace(target)
        print(f"Echidna: installed {ECHIDNA_VERSION}; GitHub release SHA-256 verified")
        return True
    except Exception as exc:
        print(f"Echidna: install failed ({type(exc).__name__})")
        return False


def install_cargo_audit() -> bool:
    if verified("cargo-audit", ["cargo", "audit", "--version"], "0.23.0"):
        return True
    cargo = shutil.which("cargo")
    if not cargo:
        print("cargo-audit: skipped; Rust/Cargo is not installed.")
        return False
    code, text = output([cargo, "install", "cargo-audit", "--version", "0.23.0", "--locked"], timeout=1800)
    print("cargo-audit: " + ("installed" if code == 0 else f"install failed ({text[-250:]})"))
    return code == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true", help="verify installed versions without downloading or changing files")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine().lower() not in {"aarch64", "arm64"}:
        print("This installer currently supports only Linux ARM64. No files were changed.", file=sys.stderr)
        return 2
    checks = (
        ("Slither", ["slither", "--version"], "0.11.6"),
        ("solc", ["solc", "--version"], SOLC_VERSION),
        ("cargo-audit", ["cargo", "audit", "--version"], "0.23.0"),
        ("Echidna", ["echidna-test", "--version"], "2.4.0"),
    )
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["PATH"] = str(BIN_DIR) + os.pathsep + os.environ.get("PATH", "")
    if args.check_only:
        results = [verified(*item) for item in checks]
        return 0 if all(results) else 1
    install_slither()
    install_solc()
    install_cargo_audit()
    install_echidna()
    print("Not installed: Foundry, Solana CLI, Anchor, and Mythril; their native support for this Ubuntu ARM64/Python environment is not sufficiently verified. Rust compiler, rustfmt, and Clippy are provided by the existing toolchain.")
    results = [verified(*item) for item in checks]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
