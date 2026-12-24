SentinelSec AI 3

Safe Web3 bounty discovery and authorized source-review workspace.

Features:
- Discover public Immunefi listings and filter by reward, launch year, KYC, and invite-only status.
- Persist deduplication state between runs.
- Run Slither on Solidity sources and Foundry tests when foundry.toml exists.
- Export JSON and Markdown reports as workflow artifacts.

Run Actions > SentinelSec Discovery > Run workflow. Download the discovery-results artifact. The feed is only a lead generator: verify all rules, reward, KYC, dates, chain, addresses, and repository scope on the official program page.

For source review, run Actions > Authorized Source Review. Supply an HTTPS Git URL and official scope URL, and confirm the exact source/asset is authorized. This runs local analysis/tests only; it does not send transactions or submit reports.

Local setup: python -m pip install -e ".[dev]" ; pytest ; python -m sentinelsec discover

Defaults: minimum max bounty USD 1500; launch year 2026; exclude explicitly KYC-required and invite-only programs. Unknown KYC status is not proof that a program is KYC-free.

Limitations: this is a functional discovery and source-triage foundation, not an autonomous exploit engine. The feed schema may change. Static-analysis findings are not proof of exploitability. A human must confirm exact scope and deployment/source correspondence, triage findings, and prepare any disclosure. No production attacks, transactions, or automatic report submissions.