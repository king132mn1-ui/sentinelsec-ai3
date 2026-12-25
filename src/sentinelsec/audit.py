from __future__ import annotations

import json
import shutil
import subprocess
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


def run_command(command: list[str], cwd: Path, timeout: int) -> dict:
    if not shutil.which(command[0]):
        return {"command": command, "status": "tool_missing", "exit_code": None, "output": ""}
    try:
        process = subprocess.run(
            command,
            cwd=cwd,
            text=True,
            errors="replace",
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
    except OSError as exc:
        return {"command": command, "status": "execution_error", "exit_code": None, "output": str(exc)[:2000]}


def git_value(source: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=source, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False
        )
        return result.stdout.strip() if result.returncode == 0 else ""
    except OSError:
        return ""


def _safe_git_remote(source: Path) -> str:
    raw = git_value(source, "config", "--get", "remote.origin.url")
    try:
        if raw.startswith("https://"):
            parsed = urlsplit(raw)
            if parsed.hostname and not parsed.username and not parsed.password:
                return f"https://{parsed.hostname}{parsed.path}"
        elif raw.startswith("git@") and ":" in raw:
            host, path = raw[4:].split(":", 1)
            if host and path and "@" not in host and "?" not in path:
                return f"https://{host}/{path}"
    except ValueError:
        return ""
    return ""


def _validated_https_url(value: str, label: str, required: bool = False) -> str:
    if not value and not required:
        return ""
    try:
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError
        if parsed.port not in (None, 443) or parsed.fragment:
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be a valid HTTPS URL without credentials or fragments") from exc
    return value


def _manifest_workspaces(source: Path, excluded: set[str]) -> list[Path]:
    root_manifest = source / "Cargo.toml"
    if root_manifest.is_file():
        return [root_manifest]
    manifests = [
        path for path in source.rglob("Cargo.toml")
        if path.is_file() and not (excluded & set(path.relative_to(source).parts))
    ]
    roots: dict[Path, Path] = {}
    for manifest in manifests:
        workspace_manifest = None
        for parent in manifest.parent.parents:
            candidate = parent / "Cargo.toml"
            if candidate == manifest or not candidate.is_file():
                continue
            try:
                with candidate.open("rb") as stream:
                    parsed = tomllib.load(stream)
                if isinstance(parsed.get("workspace"), dict):
                    workspace_manifest = candidate
                    break
            except (OSError, tomllib.TOMLDecodeError):
                continue
        selected = workspace_manifest or manifest
        roots[selected] = selected
    return sorted(roots.values(), key=lambda path: (len(path.parts), str(path)))


def _slither_result(source: Path, output: Path) -> dict:
    output_path = (output / "slither.json").resolve()
    result = run_command(["slither", ".", "--json", str(output_path)], source, 1800)
    if result["status"] == "tool_missing":
        return result
    parsed = None
    if output_path.is_file():
        try:
            parsed = json.loads(output_path.read_text(encoding="utf-8"))
            detectors = parsed.get("results", {}).get("detectors") if isinstance(parsed, dict) else None
            if not isinstance(detectors, list):
                raise ValueError("Slither JSON did not contain a detector list")
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            result["status"] = "invalid_output"
            result["output"] = (result.get("output", "") + f"\nInvalid Slither JSON: {exc}")[-50000:]
            return result
        count = len(detectors)
        result["finding_count"] = count
        if count:
            result["status"] = "completed_with_findings"
            result["finding_status"] = "scanner_output_unconfirmed"
        elif result.get("exit_code") == 0:
            result["status"] = "completed_no_findings"
        else:
            result["status"] = "analysis_error"
        return result
    if result.get("exit_code") == 0:
        result["status"] = "invalid_output"
        result["output"] = (result.get("output", "") + "\nSlither exited successfully but did not create JSON output.")[-50000:]
    return result


def _append_result(results: list[dict], command: list[str], status: str, message: str, manifest: str | None = None) -> None:
    item = {"command": command, "status": status, "exit_code": None, "output": message}
    if manifest:
        item["manifest"] = manifest
    results.append(item)


def run_source_review(
    source_dir: str,
    report_dir: str,
    scope_url: str,
    authorization_confirmed: bool,
    repository_url: str = "",
    run_build_checks: bool = False,
) -> dict:
    if not authorization_confirmed:
        raise ValueError("Authorization confirmation is required")
    scope_url = _validated_https_url(scope_url, "Official scope URL", required=True)
    repository_url = _validated_https_url(repository_url, "Repository URL")
    source = Path(source_dir).resolve()
    if not source.is_dir() or not any(source.iterdir()):
        raise ValueError("Source directory is missing or empty")
    output = Path(report_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    repository = repository_url or _safe_git_remote(source)
    commit_hash = git_value(source, "rev-parse", "HEAD")
    excluded = {".git", "target", "node_modules", "vendor", ".anchor", ".venv"}
    solidity = [path for path in source.rglob("*.sol") if path.is_file() and not (excluded & set(path.relative_to(source).parts))]
    rust_manifests = _manifest_workspaces(source, excluded)
    anchor_manifests = [
        path for path in source.rglob("Anchor.toml")
        if path.is_file() and not (excluded & set(path.relative_to(source).parts))
    ]
    anchor_manifest = source / "Anchor.toml" if (source / "Anchor.toml").is_file() else (anchor_manifests[0] if anchor_manifests else None)
    results: list[dict] = []

    if solidity:
        results.append(_slither_result(source, output))
    else:
        _append_result(results, ["slither", "."], "not_applicable", "No Solidity files found.")

    if (source / "foundry.toml").is_file():
        if run_build_checks:
            results.append(run_command(["forge", "test", "-vv"], source, 3600))
        else:
            _append_result(results, ["forge", "test", "-vv"], "skipped_build_checks_disabled", "Build/test commands are opt-in because target build scripts can execute code.")
    else:
        _append_result(results, ["forge", "test", "-vv"], "not_applicable", "No foundry.toml found.")

    if rust_manifests:
        for manifest in rust_manifests:
            workspace = manifest.parent
            manifest_name = str(manifest.relative_to(source))
            fmt = run_command(["cargo", "fmt", "--all", "--manifest-path", str(manifest), "--", "--check"], workspace, 600)
            fmt["manifest"] = manifest_name
            results.append(fmt)
            if run_build_checks:
                for command, timeout in (
                    (["cargo", "test", "--workspace", "--all-targets", "--manifest-path", str(manifest)], 3600),
                    (["cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--manifest-path", str(manifest), "--", "-D", "warnings"], 1800),
                ):
                    result = run_command(command, workspace, timeout)
                    result["manifest"] = manifest_name
                    results.append(result)
                lockfile = manifest.parent / "Cargo.lock"
                if lockfile.is_file():
                    result = run_command(["cargo", "audit", "--json", "--file", str(lockfile)], workspace, 900)
                    result["manifest"] = manifest_name
                    results.append(result)
                else:
                    _append_result(results, ["cargo", "audit", "--json"], "skipped_no_lockfile", "Cargo Audit was not run because the workspace has no lockfile.", manifest_name)
            else:
                _append_result(results, ["cargo", "test", "--workspace"], "skipped_build_checks_disabled", "Cargo build scripts and tests are opt-in.", manifest_name)
                _append_result(results, ["cargo", "clippy", "--workspace"], "skipped_build_checks_disabled", "Cargo build scripts are opt-in.", manifest_name)
                _append_result(results, ["cargo", "audit", "--json"], "skipped_build_checks_disabled", "Cargo Audit may resolve dependencies; enable build checks in a disposable environment.", manifest_name)
    else:
        _append_result(results, ["cargo", "test", "--workspace"], "not_applicable", "No Cargo.toml manifest found.")

    if anchor_manifest:
        anchor_name = str(anchor_manifest.relative_to(source))
        if run_build_checks:
            for command, timeout in ((["anchor", "build"], 3600), (["anchor", "test"], 3600)):
                result = run_command(command, anchor_manifest.parent, timeout)
                result["manifest"] = anchor_name
                results.append(result)
        else:
            _append_result(results, ["anchor", "build"], "skipped_build_checks_disabled", "Anchor build and tests can execute project code; they are opt-in.", anchor_name)
            _append_result(results, ["anchor", "test"], "skipped_build_checks_disabled", "Anchor tests are opt-in and must run in an isolated local validator environment.", anchor_name)

    summary = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repository_url": repository,
        "commit_hash": commit_hash,
        "program_url": scope_url,
        "scope_url": scope_url,
        "scope_verification_status": "operator_confirmed_requires_independent_verification",
        "authorization_confirmed_by_operator": True,
        "build_checks_enabled": bool(run_build_checks),
        "source_path": str(source),
        "solidity_file_count": len(solidity),
        "rust_manifest_found": bool(rust_manifests),
        "rust_manifests": [path.relative_to(source).as_posix() for path in rust_manifests],
        "anchor_project_found": anchor_manifest is not None,
        "anchor_manifest": anchor_manifest.relative_to(source).as_posix() if anchor_manifest else None,
        "results": results,
        "limitations": [
            "Static-analysis output is scanner output, not proof of exploitability or a confirmed finding.",
            "Build checks are opt-in because target build scripts and tests can execute code.",
            "No production transactions or live-target tests were performed.",
            "Operator must independently verify exact in-scope assets and source/commit correspondence.",
            "Anchor build/test runs only when explicitly enabled and available; discovery of Anchor.toml alone is not Solana audit coverage.",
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
        f"- Rust workspaces: {', '.join(summary['rust_manifests']) if rust_manifests else 'none'}",
        f"- Anchor manifest: {summary['anchor_manifest'] or 'none'}",
        f"- Build checks enabled: {'yes' if run_build_checks else 'no'}",
        "",
        "## Tool results",
        "",
    ]
    for item in results:
        lines += [f"### {' '.join(item['command'])}", f"- Status: {item['status']}", f"- Exit code: {item.get('exit_code')}"]
        if item.get("manifest"):
            lines.append(f"- Manifest: {item['manifest']}")
        if "finding_count" in item:
            lines.append(f"- Scanner output count: {item['finding_count']}")
            if item.get("finding_status"):
                lines.append(f"- Finding status: {item['finding_status']}")
        lines += ["", "```text", item.get("output", "")[-12000:], "```", ""]
    lines += ["## Limitations", *[f"- {item}" for item in summary["limitations"]]]
    (output / "audit-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary
