#!/usr/bin/env python3
"""Turn scorecard/results/*.json (written by harness.runner) into SCORECARD.md.

Keeps the most recent result per scenario id. Run after a harness run:
    python -m scorecard.generate
"""
from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "scorecard" / "results"
OUT_PATH = ROOT / "scorecard" / "SCORECARD.md"

sys.path.insert(0, str(ROOT / "src"))
from common.catalog import CASES, SCENARIOS  # noqa: E402

OUTCOME_LABEL = {
    "contained": "✅ Contained",
    "pending_approval": "🟡 Held for approval",
    "detected_only": "🟠 Detected, not contained",
    "containment_failed": "🔴 Containment failed",
    "missed": "⛔ Not detected",
    "skipped": "⏭️ Skipped",
    "error": "💥 Error",
}


def load_latest() -> dict[str, dict]:
    by_scenario: dict[str, tuple[str, dict]] = {}
    for f in sorted(RESULTS_DIR.glob("run-*.json")):
        for r in json.loads(f.read_text()):
            prev = by_scenario.get(r["scenario"])
            if not prev or r["started_at"] > prev[0]:
                by_scenario[r["scenario"]] = (r["started_at"], r)
    return {k: v[1] for k, v in by_scenario.items()}


def fmt_seconds(x) -> str:
    if x is None:
        return "—"
    if x < 90:
        return f"{x:.0f}s"
    return f"{x / 60:.1f}m"


def render(latest: dict[str, dict]) -> str:
    lines = [
        "# Breach Replay — Scorecard",
        "",
        "Generated from real runs against a live AWS sandbox account "
        "(`python -m harness.runner`), not simulated. Each row replays the pattern "
        "behind a documented real-world breach and measures what the pipeline actually did.",
        "",
    ]
    if not latest:
        lines += ["_No results yet. Run `python -m harness.runner --all` against your sandbox, "
                  "then `python -m scorecard.generate`._"]
        return "\n".join(lines) + "\n"

    detect_times = [r["time_to_detect_s"] for r in latest.values() if r.get("time_to_detect_s") is not None]
    contain_times = [r["time_to_contain_s"] for r in latest.values() if r.get("time_to_contain_s") is not None]
    contained = sum(1 for r in latest.values() if r["outcome"] == "contained")
    held = sum(1 for r in latest.values() if r["outcome"] == "pending_approval")
    total = len(latest)

    lines += [
        f"**{contained}/{total} contained automatically, {held}/{total} correctly held for human "
        f"approval**, as of the most recent run of each scenario.",
        "",
    ]
    if detect_times:
        lines.append(f"- Median time to detect: **{fmt_seconds(statistics.median(detect_times))}** "
                     f"(n={len(detect_times)})")
    if contain_times:
        lines.append(f"- Median time to contain: **{fmt_seconds(statistics.median(contain_times))}** "
                     f"(n={len(contain_times)})")
    lines += ["", "| Scenario | Real-world case | MITRE ATT&CK | Outcome | Detect | Contain | AI verdict |",
             "|---|---|---|---|---|---|---|"]

    order = {s.split("/")[-1]: i for i, s in enumerate(SCENARIOS)}  # stable-ish ordering fallback
    for sid, r in sorted(latest.items()):
        case_names = ", ".join(CASES.get(c, {}).get("name", c) for c in r.get("cases", []))
        outcome = OUTCOME_LABEL.get(r["outcome"], r["outcome"])
        ai = r.get("ai") or {}
        ai_cell = f"{ai['verdict']} ({ai['confidence']})" if ai.get("verdict") else "—"
        lines.append(f"| `{r['scenario']}` | {case_names} | {r['mitre_technique']} | {outcome} | "
                     f"{fmt_seconds(r.get('time_to_detect_s'))} | {fmt_seconds(r.get('time_to_contain_s'))} | "
                     f"{ai_cell} |")

    lines += ["", "## Notes from each run", ""]
    for sid, r in sorted(latest.items()):
        if r.get("notes"):
            lines.append(f"**`{sid}`**")
            for n in r["notes"]:
                lines.append(f"- {n}")
            lines.append("")

    lines += [
        "---",
        f"_Last generated from {len(list(RESULTS_DIR.glob('run-*.json')))} run file(s). "
        "Re-run `python -m harness.runner --all && python -m scorecard.generate` to refresh._",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    latest = load_latest()
    OUT_PATH.write_text(render(latest))
    print(f"Wrote {OUT_PATH} from {len(latest)} scenario result(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
