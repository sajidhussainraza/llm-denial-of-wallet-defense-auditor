# Lab guide (classroom / self-study)

1. Run the three samples and compare the verdicts.
2. Take `examples/sample-exposed.json`. For each finding, write where the
   control would live in a real stack (gateway, app code, provider console).
3. Estimate the worst-case daily cost of the exposed app: requests/day with
   no rate limit x max tokens x your provider price. That number is the
   denial-of-wallet risk in money, not theory.
4. Flip controls to true one at a time and watch which single fix buys the
   most score. Discuss why rate limiting outranks the dashboard.
5. Gate it: run with `--fail-below 75` and confirm exit code 1, then fix the
   sample until it passes.

Only ever test cost controls on systems you own or have written permission
to assess. Never loop prompts against someone else's endpoint.
