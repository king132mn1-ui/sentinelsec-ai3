# SentinelSec AI 3

SentinelSec AI 3 is a safe Web3 security-research workspace for public bounty discovery and **authorized, local-only** source review. It supports Solidity/EVM and Rust workspaces, preserves resumable state, and produces JSON/Markdown evidence for human triage. It is not an exploit engine and never submits reports or sends production transactions.

## Safety boundary

Use only public bounty programs and repositories explicitly listed in scope or covered by written authorization. A discovery result is a lead, not proof of eligibility. Missing KYC data is represented as `null`, never as KYC-free. Operator confirmation is recorded separately from independent scope/deployment verification. Static-analysis warnings are unconfirmed findings until reproduced locally and reviewed by a human.

## Quick start

```bash
python scripts/project.py setup
python scripts/project.py test
python -m sentinelsec discover
python scripts/project.py dashboard
```

The helper uses the repository's `.venv` on both Windows and Linux. On Windows, use `py -3 scripts\project.py setup` if `python` is not the Python 3 launcher. Manual virtual-environment setup is also supported.

Discovery reads `config/settings.json`, writes new candidates to `reports/candidates.json`, and persists resumable state locally to `data/state.json`. When `SUPABASE_URL` and the server-only `SUPABASE_SERVICE_ROLE_KEY` are configured, Supabase is the authoritative resume source and stores programs, tasks, execution records, application state, and events before the local cache is updated. The second run resumes the queue and does not reprocess already-seen program IDs. The local feed cache is stored in `data/immunefi-cache.json` and is ignored by Git.

## Discovery configuration

The default source is Immunefi's public feed. Configure `feed_url`, `minimum_bounty_usd` (default `1500`), `launch_year`, KYC/invite filters, request timeout, retry attempts/backoff, cache path, and cache TTL in `config/settings.json`. The parser currently handles `kyc`, `kycRequired`, `websiteUrl`, `githubUrl`, `maxBounty`, reward objects, launch dates, and common wrapper schemas. It never invents a missing official link.

A failed request is retried with exponential backoff. If the request still fails, a fresh-enough cache may be used; otherwise the run fails without replacing the last good state. State writes are atomic and keep a `.bak` copy. Schema version 1 is migrated to version 2. Historical metadata and changed candidate IDs are retained in the state file.

Feed fetching validates that every DNS answer is globally routable and then **pins** the validated socket address for the actual TLS connection (SNI and certificate hostname checks still use the original hostname), so a second DNS lookup cannot rebind the destination between validation and connect. Redirects and ambient proxies are disabled. This mirrors the outbound webhook pinning.

Queue contract: discovery creates tasks with both `repository_urls` (list) and `repository_url` (first URL, or `""`). `next_authorized_task` accepts legacy rows that only stored the plural field and normalizes them. A task is runnable only when `status` is `authorized`/`retryable`, `authorization_confirmed` is true, and repository URL, pinned `source_commit_sha`, and `official_scope_url` are all present.

## Authorized source review

Only start this command after independently verifying the official program rules, exact repository, commit/source correspondence, deployments, networks, and excluded assets:

```bash
python -m sentinelsec audit \
  --source target-source \
  --repository-url https://github.com/example/project \
  --scope-url https://example.org/bug-bounty/scope \
  --confirm-authorization \
  --report-dir reports/audit
```

The command validates HTTPS URLs, records the repository URL and checked-out commit when available, and runs applicable local tools:

- Solidity: Slither when Solidity files are present.
- Foundry: build/tests are skipped by default even when `foundry.toml` exists.
- Rust/Solana/Anchor: rustfmt check is run when a Cargo manifest is found; cargo tests, Clippy, Cargo Audit, Forge tests, and Anchor tests are opt-in with `--run-build-checks` because they may compile or execute target code. Anchor.toml is recorded as project context; this is not a Solana validator, deployment, or program-test harness.

Missing tools, failed builds, timeouts, and non-zero exits are recorded as tool results. They are not converted into vulnerability claims. Run untrusted target builds in a disposable environment without GitHub credentials or production secrets.

On Linux ARM64, `python scripts/install-tools.py` installs only the versions verified for that host: Slither 0.11.6, solc 0.8.31 (pinned SHA-256), Echidna 2.4.0 (GitHub release SHA-256), and cargo-audit 0.23.0. `python scripts/install-tools.py --check-only` verifies versions without changes. The installer deliberately does not install Foundry, Solana CLI, Anchor, or Mythril where native compatibility is unconfirmed; the audit report will record unavailable tools rather than treating them as passed.

## Reports

Discovery reports are JSON candidate records containing bounty, launch, KYC, invite-only, chain, repository, eligibility, and raw feed fields. Audit reports contain JSON and Markdown with repository URL, commit hash, program/scope URL, authorization status, files detected, commands, exit statuses, tool output, and limitations. A report may say `incomplete` or `requires independent verification`; that is intentional.

## Local dashboard

The repository includes a local dashboard backed by real state and reports; it does not display synthetic metrics. Local-only development can use JSON files. When the server-side Supabase key is configured, programs, task state, findings, and events are read from and written to Supabase instead. To create a local venv and install the app, use `python scripts/project.py setup`, then:

```bash
sentinelsec-dashboard
# open http://127.0.0.1:8787
```

It shows discovery counts, current candidates, official links when the feed provides them, verified tool versions, reports, persisted findings, local repository metadata, and test status. GitHub credentials are not read and remote workflow runs are not queried. The **Run discovery** action invokes the normal CLI with a single-process lock. Finding status changes are written to `data/findings.json` with a status history. External authorized audits are intentionally not started by a browser button because scope and authorization must be independently verified first. The dashboard has no user login and is strictly loopback-only: startup rejects non-loopback bind addresses, and requests require a local Host. State-changing API calls require a same-origin `Origin`, same-origin Fetch Metadata when supplied, and JSON content type. Security headers and no-store caching are applied. Do not expose it through a reverse proxy, tunnel, or network interface; it is designed for one trusted local operator, not multi-user hosting.

### Cloud dashboard (Vercel)

`app/main.py` serves the same dashboard read-only on Vercel (`https://sentinelsec-ai3.vercel.app/`). It reads programs, tasks, executions, findings, and events from Supabase when `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY` are configured server-side, and falls back to local files otherwise. The **Task queue** view shows persisted tasks (starting at `awaiting_authorization`) and recent executions; it never starts an external audit.

Authentication accepts either a matching `DASHBOARD_TOKEN` (sent as the `X-Sentinel-Token` header, compared in constant time) or a request that verifiably traversed Vercel's authenticated edge (`x-vercel-oidc-token` + `x-vercel-proxy-signature`, set by Vercel on every forwarded request; client-supplied copies are stripped at the edge and unauthenticated requests to SSO-protected deployments never reach the app). With neither, APIs fail closed (`503` when no token is configured, `401` on mismatch) — so disabling SSO or bypassing it via a custom domain cannot silently expose the API. Set `DASHBOARD_TOKEN` in the Vercel Production environment for token-based access. Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CSP, `Cache-Control: no-store`) are applied to every response.

## API keys, secrets, and webhooks

The current Immunefi discovery source is public and requires no API key. Solidity/Rust analyzers run locally and do not require provider credentials. For cloud persistence, provide `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` only through server-side environment/CI secret settings; the publishable `SUPABASE_KEY` is never accepted as privileged access. Do not put secrets in `config/settings.json`, reports, source control, browser code, or command-line arguments. The dashboard health endpoint reports whether the server-side storage connection is ready without returning secret values.

An optional **outgoing** discovery webhook is supported. Set `SENTINELSEC_WEBHOOK_URL` to a public HTTPS endpoint and `SENTINELSEC_WEBHOOK_SECRET` to a random secret of at least 32 bytes using your shell/CI secret store. The process sends only aggregate candidate/new/changed counts; it signs the exact JSON body with HMAC-SHA256 and sends `X-SentinelSec-Timestamp` and `X-SentinelSec-Signature: sha256=...`. Missing webhook configuration disables delivery; failed delivery does not discard a successful discovery run. Redirects, non-HTTPS URLs, private/local destinations, and nonstandard ports are rejected. Never commit the webhook secret. Incoming webhooks are not implemented.

## GitHub Actions

- **SentinelSec Discovery** supports manual `workflow_dispatch` and `23 */6 * * *` (every six hours, UTC). It installs the package, runs tests, fetches discovery data, persists the complete snapshot to Supabase, and uploads `discovery-results`. Configure `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` in GitHub Actions secrets; with `SENTINELSEC_REQUIRE_CLOUD=1`, a missing server key fails closed before discovery. A cron expression alone does not prove that scheduled runs are active or healthy; verify a successful scheduled run in Actions.
- **Authorized Source Review** accepts an HTTPS repository URL, official scope URL, and an explicit authorization confirmation. It validates URLs, clones the authorized source, installs Slither/Foundry/Rust tooling on the runner, runs local review, and uploads `authorized-source-review`.
- **SentinelSec Tests** runs on pull requests, pushes to `main`, and manual dispatch. Its CI matrix covers Ubuntu and Windows with Python 3.11 and 3.14; it installs the package, runs the full test suite, and compiles Python modules.

Workflow permissions are least-privilege per job. The discovery workflow uses `contents: read`; persistent state belongs in Supabase rather than commits to the source branch. The authorized review workflow uses `contents: read`. No workflow sends transactions or submits reports. The authorized review job must not be given repository secrets; run third-party build scripts only in a disposable, credential-free environment.

## Troubleshooting

- If discovery cannot reach Immunefi, check the feed URL and network access; retries and cache are automatic but do not hide a stale failure.
- If Slither reports a compiler/solc failure, install a compiler compatible with the target's declared Solidity version or use the project's Foundry/Hardhat configuration.
- If Foundry is not applicable, verify that the target actually contains `foundry.toml`.
- If Rust review reports `tool_missing`, install the named free tool and rerun; do not treat the absence as a clean audit.
- If GitHub Actions is not visible, verify the workflow files are committed on the default branch and that Actions are enabled for the repository.

## Development checks

```bash
pytest -q
python -m compileall -q src tests
```

The test suite covers feed normalization, unknown KYC behavior, retry/cache behavior, filtering and deduplication, state migration and corrupt-state recovery, changed programs, URL authorization, audit provenance, and report generation.

## Explicit limitations

See [README.ar.md](README.ar.md) for Arabic setup and operations guidance. This repository includes a local dashboard, CLI, and GitHub Actions workflows. It does not claim complete Solana validator/Anchor integration, automatic exploit validation, guaranteed vulnerability discovery, production fork testing, or automatic disclosure. Every potential finding requires scope verification, local reproduction, evidence review, and human approval.
