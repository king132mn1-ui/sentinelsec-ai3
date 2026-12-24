import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def run_command(command: list[str], cwd: Path, timeout: int) -> dict:
    if not shutil.which(command[0]):
        return {"command": command, "status": "tool_missing", "exit_code": None, "output": ""}
    try:
        process = subprocess.run(
            command,
            cwd=cwd,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "status": "completed" if process.returncode == 0 else "nonzero_exit",
            "exit_code": process.returncode,
            "output": process.stdout[-50000:],
        }
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        return {"command": command, "status": "timeout", "exit_code": None, "output": str(output)[-50000:]}


def git_value(source: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=source, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False
        )
        return result.stdout.strip() if result.returncode == 0 else ""
    except OSError:
        return ""


def run_source_review(
    source_dir: str,
    report_dir: str,
    scope_url: str,
    authorization_confirmed: bool,
    repository_url: str = "",
) -> dict:
    if not authorization_confirmed:
        raise ValueError("Authorization confirmation is required")
    if not scope_url.startswith("https://"):
        raise ValueError("Official scope URL must use HTTPS")
    if repository_url and not repository_url.startswith("https://"):
        raise ValueError("Repository URL must use HTTPS")
    source = Path(source_dir).resolve()
    if not source.is_dir() or not any(source.iterdir()):
        raise ValueError("Source directory is missing or empty")
    output = Path(report_dir)
    output.mkdir(parents=True, exist_ok=True)
    repository = repository_url or git_value(source, "config", "--get", "remote.origin.url")
    commit_hash = git_value(source, "rev-parse", "HEAD")
    excluded = {".git", "target", "node_modules", "vendor", ".anchor"}
    solidity = [path for path in source.rglob("*.sol") if not (excluded & set(path.relative_to(source).parts))]
    rust_manifests = [source / "Cargo.toml"] if (source / "Cargo.toml").is_file() else [
        path for path in source.rglob("Cargo.toml") if not (excluded & set(path.relative_to(source).parts))
    ]
    rust_manifests = sorted(set(rust_manifests), key=lambda path: (len(path.parts), str(path)))
    anchor_manifest = source / "Anchor.toml"
    results = []
    if solidity:
        slither_result = run_command(["slither", ".", "--json", str((output / "slither.json").resolve())], source, 1800)
        slither_json = output / "slither.json"
        if slither_result["status"] == "nonzero_exit" and slither_json.exists():
            try:
                slither_data = json.loads(slither_json.read_text(encoding="utf-8"))
                detectors = slither_data.get("results", {}).get("detectors", [])
                slither_result["status"] = "completed_with_findings"
                slither_result["finding_count"] = len(detectors)
                slither_result["finding_status"] = "unconfirmed_requires_manual_triage"
            except (OSError, TypeError, ValueError, json.JSONDecodeError):
                pass
        results.append(slither_result)
    else:
        results.append({"command": ["slither", "."], "status": "not_applicable", "exit_code": None, "output": "No Solidity files found."})
    if (source / "foundry.toml").exists():
        results.append(run_command(["forge", "test", "-vv"], source, 3600))
    else:
        results.append({"command": ["forge", "test", "-vv"], "status": "not_applicable", "exit_code": None, "output": "No foundry.toml found."})
    if rust_manifests:
        for manifest in rust_manifests:
            crate_dir = manifest.parent
            manifest_name = str(manifest.relative_to(source))
            commands = (
                (["cargo", "test", "--workspace", "--all-targets"], 3600),
                (["cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings"], 1800),
                (["cargo", "fmt", "--all", "--", "--check"], 600),
                (["cargo", "audit", "--json"], 900),
            )
            for command, timeout in commands:
                result = run_command(command, crate_dir, timeout)
                result["manifest"] = manifest_name
                results.append(result)
    else:
        results.append({"command": ["cargo", "test", "--workspace"], "status": "not_applicable", "exit_code": None, "output": "No Cargo.toml manifest found."})
    summary = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repository_url": repository,
        "commit_hash": commit_hash,
        "program_url": scope_url,
        "scope_url": scope_url,
        "scope_verification_status": "operator_confirmed_requires_independent_verification",
        "authorization_confirmed_by_operator": True,
        "source_path": str(source),
        "solidity_file_count": len(solidity),
        "rust_manifest_found": bool(rust_manifests),
        "rust_manifests": [path.relative_to(source).as_posix() for path in rust_manifests],
        "anchor_project_found": anchor_manifest.is_file(),
        "results": results,
        "limitations": [
            "Static-analysis output is not proof of exploitability.",
            "No production transactions or live-target tests were performed.",
            "Operator must verify exact in-scope deployment and source/commit correspondence.",
            "Findings require manual triage and local reproduction before disclosure.",
        ],
    }
    (output / "audit-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# SentinelSec AI source review",
        "",
        f"- Repository: {repository or 'unknown'}",
        f"- Commit: {commit_hash or 'unknown'}",
        f"- Program/scope URL: {scope_url}",
        "- Scope verification: operator confirmed; independent program/source/deployment verification still required",
        f"- Solidity files: {len(solidity)}",
        f"- Rust manifests: {', '.join(summary['rust_manifests']) if rust_manifests else 'none'}",
        f"- Anchor.toml: {'yes' if anchor_manifest.is_file() else 'no'}",
        "",
        "## Tool results",
        "",
    ]
    for item in results:
        lines += [f"### {' '.join(item['command'])}", f"- Status: {item['status']}", f"- Exit code: {item.get('exit_code')}"]
        if "finding_count" in item:
            lines += [f"- Findings emitted: {item['finding_count']}", f"- Finding status: {item['finding_status']}"]
        lines += ["", "```text", item.get("output", "")[-12000:], "```", ""]
    lines += ["## Limitations", *[f"- {item}" for item in summary["limitations"]]]
    (output / "audit-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary
