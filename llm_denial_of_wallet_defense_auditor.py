#!/usr/bin/env python3
"""LLM Denial-of-Wallet Defense Auditor.

Audits a declared LLM application posture (JSON you write) for controls
that stop cost-exhaustion / denial-of-wallet abuse: rate limits, token
budgets, spend caps, anomaly alerting and a kill switch.

Offline by design: reads only the JSON file you pass. No network code.
Only assess systems you own or have permission to assess.
"""
import argparse
import csv
import io
import json
import sys

CHECKS = [
    # key, severity, weight, finding, fix
    ("per_user_rate_limit", "critical", 18,
     "No per-user rate limit",
     "Limit requests per user/IP/API key per minute and per day."),
    ("token_budget_per_request", "critical", 16,
     "No per-request token budget",
     "Cap input + output tokens per request and per session."),
    ("monthly_spend_cap", "high", 14,
     "No monthly spend cap",
     "Set a hard provider-side monthly budget that stops traffic."),
    ("anomaly_alerting", "high", 12,
     "No cost anomaly alerting",
     "Alert on spend velocity (e.g. 2x baseline in an hour)."),
    ("max_output_tokens_capped", "high", 10,
     "max_output_tokens not capped",
     "Always set a sane max_output_tokens on every call."),
    ("retry_backoff_capped", "medium", 8,
     "Retries not capped with backoff",
     "Cap retries, add exponential backoff with jitter, no retry storms."),
    ("bot_challenge_on_abuse", "medium", 8,
     "No bot challenge on abuse signals",
     "Add CAPTCHA / proof-of-work / auth step-up when abuse is detected."),
    ("cost_dashboard_reviewed", "medium", 7,
     "Cost dashboard not reviewed on a schedule",
     "Review per-feature and per-user cost weekly; tag spend by feature."),
    ("kill_switch", "medium", 7,
     "No tested kill switch",
     "Keep a one-action switch that disables the LLM feature, and test it."),
]
CRITICALITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def grade(score):
    for cut, g in [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (40, "E")]:
        if score >= cut:
            return g
    return "F"


def verdict(score):
    for cut, v in [(90, "HARDENED"), (75, "SUPERVISED"), (55, "EXPOSED"),
                   (35, "UNGUARDED")]:
        if score >= cut:
            return v
    return "CRITICAL"


def audit(data):
    if not isinstance(data, dict) or not isinstance(data.get("llm_apps"), list) \
            or not data["llm_apps"]:
        raise ValueError("input must contain a non-empty 'llm_apps' list")
    items, weighted, weights = [], 0.0, 0
    for app in data["llm_apps"]:
        if not isinstance(app, dict) or "id" not in app:
            raise ValueError("each llm_app needs an 'id'")
        crit = str(app.get("criticality", "medium")).lower()
        if crit not in CRITICALITY_WEIGHT:
            raise ValueError(f"unknown criticality: {crit!r}")
        findings, earned = [], 0
        for key, sev, weight, finding, fix in CHECKS:
            if app.get(key) is True:
                earned += weight
            else:
                findings.append({"check": key, "severity": sev,
                                 "weight": weight, "finding": finding,
                                 "fix": fix})
        score = round(earned, 1)  # weights sum to 100
        w = CRITICALITY_WEIGHT[crit]
        weighted += score * w
        weights += w
        items.append({"id": app["id"], "criticality": crit, "score": score,
                      "grade": grade(score), "findings": findings})
    overall = round(weighted / weights, 1)
    return {"organization": data.get("organization", "Example Organization"),
            "overall_score": overall, "grade": grade(overall),
            "verdict": verdict(overall), "apps": items}


def render_text(r):
    lines = [f"LLM Denial-of-Wallet Defense Audit - {r['organization']}",
             f"Overall: {r['overall_score']}/100  Grade {r['grade']}  "
             f"Verdict: {r['verdict']}", ""]
    for a in r["apps"]:
        lines.append(f"[{a['id']}] criticality={a['criticality']} "
                     f"score={a['score']}/100 grade={a['grade']}")
        if not a["findings"]:
            lines.append("  No findings. All denial-of-wallet controls declared.")
        for f in a["findings"]:
            lines.append(f"  - ({f['severity']}, -{f['weight']}) "
                         f"{f['finding']}. Fix: {f['fix']}")
    return "\n".join(lines) + "\n"


def render_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["app_id", "criticality", "app_score", "check", "severity",
                "weight", "finding", "fix"])
    for a in r["apps"]:
        if not a["findings"]:
            w.writerow([a["id"], a["criticality"], a["score"], "", "", "",
                        "No findings", ""])
        for f in a["findings"]:
            w.writerow([a["id"], a["criticality"], a["score"], f["check"],
                        f["severity"], f["weight"], f["finding"], f["fix"]])
    return buf.getvalue()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("input", help="JSON file declaring your LLM apps")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text")
    p.add_argument("--output", help="write report to this file instead of stdout")
    p.add_argument("--fail-below", type=float, default=None,
                   help="exit 1 if overall score is below this value")
    args = p.parse_args(argv)
    try:
        with open(args.input, encoding="utf-8") as fh:
            result = audit(json.load(fh))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = {"text": render_text, "csv": render_csv}.get(
        args.format, lambda r: json.dumps(r, indent=2) + "\n")(result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)
    if args.fail_below is not None and result["overall_score"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
