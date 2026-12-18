# Scoring

Per app, earned check weights sum to a score out of 100. The overall score
is the criticality-weighted average across apps (critical 4, high 3,
medium 2, low 1), so a public critical chatbot counts more than an internal
low-risk helper.

Grades: A 90+, B 80+, C 70+, D 60+, E 40+, F below 40.
Verdicts: HARDENED 90+, SUPERVISED 75+, EXPOSED 55+, UNGUARDED 35+,
CRITICAL below 35.

Use `--fail-below 75` in CI to block a release whose declared cost controls
regress below SUPERVISED.
