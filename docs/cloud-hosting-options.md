# Cloud hosting decision for SentinelSec AI 3

**Reviewed:** 2026-12-25

## Conclusion

A single free provider cannot safely satisfy all of these requirements at once: a private HTTPS dashboard, persistent storage, six-hour security-analysis cycles, resumable execution, and a recurring schedule every six hours.

The practical design is a split architecture:

1. **Control plane and dashboard:** a managed HTTPS application with authenticated server-side secrets and durable database storage.
2. **Audit runner:** an isolated job runner that receives only explicitly authorized targets, enforces a hard cycle deadline, checkpoints state, and never submits bounty reports automatically.
3. **Notifications:** an outbound integration configured by the owner, with credentials stored as platform secrets.

Deployment must remain blocked until the required hosting and GitHub credentials are available. No paid service should be activated without explicit approval.

## Verified provider constraints

### GitHub Actions

GitHub-hosted jobs have a maximum execution time of six hours. This matches the requested upper bound for one audit cycle and is useful for a scheduled runner. Public repositories receive free standard-runner usage, but Actions artifacts and repository storage are not a durable database. The current repository is public, so reports or state committed to it must not contain secrets or sensitive vulnerability details.

Source: [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits)

### Cloudflare Workflows

Cloudflare Workflows can persist and sleep for long periods, but the Free plan limits compute time per step to 10ms, persists at most 100MB per instance, retains completed state for three days, and includes 3,000 steps per day. That makes it suitable for orchestration, polling, and checkpoint coordination, not for running Slither, Foundry, Echidna, Rust builds, or other analyzers directly. The Workflows pricing page also states that step and storage billing began on August 10, 2026.

Sources:

- [Cloudflare Workflows limits](https://developers.cloudflare.com/workflows/reference/limits/)
- [Cloudflare Workflows pricing](https://developers.cloudflare.com/workflows/reference/pricing/)

### Vercel Hobby

Vercel Hobby Cron Jobs can run only once per day, not every six hours. Hobby Functions have a maximum duration of 300 seconds. This is suitable for a dashboard/API endpoint or a daily lightweight sync, but not for the requested six-hour audit cycle.

Sources:

- [Vercel Cron usage and pricing](https://vercel.com/docs/schedules/cron-jobs/usage-and-pricing)
- [Vercel Function duration limits](https://vercel.com/docs/functions/configuring-functions/duration)

## Recommended implementation boundary

Until an authenticated deployment target is connected, the repository should implement and test the control-plane contracts locally:

- durable models for programs, projects, deployed contracts, verification evidence, scan jobs, checkpoints, findings, reports, and notifications;
- an allowlist and authorization gate for every target;
- deployed-source verification states (`verified`, `verification_required`, `mismatch`, `unavailable`);
- a resumable queue with one active job per project and a hard cycle deadline;
- analyzer adapters that emit reproducible evidence and classify tool output as potential evidence rather than confirmed vulnerabilities;
- report generation without external submission;
- a dashboard API that can later be placed behind an authenticated HTTPS host.

The first cloud deployment should use a private control plane and a separate isolated runner. A public GitHub Pages dashboard is not acceptable for findings, reports, queue state, or system controls.
