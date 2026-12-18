<p align="center"><img src="assets/banner.svg" alt="LLM Denial-of-Wallet Defense Auditor" width="100%"></p>

<h1 align="center">LLM Denial-of-Wallet Defense Auditor</h1>

<p align="center"><strong>Audit a declared LLM app posture for denial-of-wallet (cost-exhaustion) defenses: rate limits, token budgets, spend caps, anomaly alerts and a kill switch. Dependency-free Python CLI.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

An attacker does not need your data to hurt you. Looping expensive prompts
against an uncapped LLM endpoint can burn a month of budget in a night.
This tool turns your declared cost controls into a scored, ranked fix list
you can gate in CI, instead of discovering the gap on the invoice.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a live system, calls
> an LLM API, or touches the network, and has no network code at all. All
> shipped samples are synthetic.

## Quick start

```bash
python3 llm_denial_of_wallet_defense_auditor.py examples/sample-hardened.json
python3 llm_denial_of_wallet_defense_auditor.py examples/sample-exposed.json --format json
python3 llm_denial_of_wallet_defense_auditor.py examples/sample-critical.json --format csv --output report.csv
python3 llm_denial_of_wallet_defense_auditor.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "llm_apps": [
    {"id": "support-chatbot", "criticality": "critical",
     "per_user_rate_limit": true, "monthly_spend_cap": false}
  ]
}
```

Each app declares the controls below as true/false (missing counts as
false). `criticality` is one of critical, high, medium, low and weights
that app in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `per_user_rate_limit` | critical | 18 | No per-user rate limit |
| `token_budget_per_request` | critical | 16 | No per-request token budget |
| `monthly_spend_cap` | high | 14 | No monthly spend cap |
| `anomaly_alerting` | high | 12 | No cost anomaly alerting |
| `max_output_tokens_capped` | high | 10 | max_output_tokens not capped |
| `retry_backoff_capped` | medium | 8 | Retries not capped with backoff |
| `bot_challenge_on_abuse` | medium | 8 | No bot challenge on abuse signals |
| `cost_dashboard_reviewed` | medium | 7 | Cost dashboard not reviewed on a schedule |
| `kill_switch` | medium | 7 | No tested kill switch |

## Scoring

Per app: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, University Cyber Security Lecturer, AI Security
Engineer and AI Red Teamer, Director and Co-founder of Cyber Legends,
Lahore. More at https://cyberlegends.org

## License

MIT. See `LICENSE`.
