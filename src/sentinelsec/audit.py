import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

def run_command(command: list[str], cwd: Path, timeout: int) -> dict:
    if not shutil.which(command[0]):
        return {"command": command, "status": "tool_missing", "exit_code": None, "output": ""}
    try:
        p = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout, check=False)
        return {"command": command, "status": "completed" if p.returncode == 0 else "nonzero_exit",
                "exit_code": p.returncode, "output": p.stdout[-50000:]}
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        return {"command": command, "status": "timeout", "exit_code": None, "output": str(out)[-50000:]}

def run_source_review(source_dir: str, report_dir: str, scope_url: str, authorization_confirmed: bool) -> dict:
    if not authorization_confirmed:
        raise ValueError("Authorization confirmation is required")
    if not scope_url.startswith("https://"):
        raise ValueError("Official scope URL must use HTTPS")
    source = Path(source_dir).resolve()
    if not source.is_dir() or not any(source.iterdir()):
        raise ValueError("Source directory is missing or empty")
    output = Path(report_dir)
    output.mkdir(parents=True, exist_ok=True)
    solidity = list(source.rglob("*.sol"))
    rust_manifest = source / "Cargo.toml"
    results = []
    if solidity:
        results.append(run_command(["slither", ".", "--json", str((output / "slither.json").resolve())], source, 1800))
    else:
        results.append({"command": ["slither", "."], "status": "not_applicable", "exit_code": None,
                        "output": "No Solidity files found."})
    if (source / "foundry.toml").exists():
        results.append(run_command(["forge", "test", "-vv"], source, 3600))
    else:
        results.append({"command": ["forge", "test", "-vv"], "status": "not_applicable", "exit_code": None,
                        "output": "No foundry.toml found."})
    if rust_manifest.exists():
        results.append(run_command(["cargo", "test", "--workspace", "--all-targets"], source, 3600))
        results.append(run_command(["cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings"], source, 1800))
    else:
        results.append({"command": ["cargo", "test", "--workspace"], "status": "not_applicable", "exit_code": None,
                        "output": "No root Cargo.toml found."})
    summary = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope_url": scope_url,
        "authorization_confirmed_by_operator": True,
        "source_path": str(source),
        "solidity_file_count": len(solidity),
        "rust_manifest_found": rust_manifest.exists(),
        "results": results,
        "limitations": [
            "Static-analysis output is not proof of exploitability.",
            "No production transactions or live-target tests were performed.",
            "Operator must verify exact in-scope deployment and source/commit correspondence.",
            "Findings require manual triage and local reproduction before disclosure."
        ]
    }
    (output / "audit-summary.json").write_text(json.dumps(summary, indent=2) + "\\n")
    lines = ["# SentinelSec AI source review", "", f"- Scope: {scope_url}",
             f"- Solidity files: {len(solidity)}", f"- Rust workspace: {'yes' if rust_manifest.exists() else 'no'}",
             "", "## Tool results", ""]
    for item in results:
        lines += [f"### {' '.join(item['command'])}", f"- Status: {item['status']}",
                  f"- Exit code: {item.get('exit_code')}", "", "\x60\x60\x60text",
                  item.get("output", "")[-12000:], "\x60\x60\x60", ""]
    lines += ["## Limitations"] + [f"- {x}" for x in summary["limitations"]]
    (output / "audit-report.md").write_text("\\n".join(lines) + "\\n")
    return summary
