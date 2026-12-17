#!/usr/bin/env python3
"""
NIST AI RMF report generator.

Reads risk_register.csv (scored findings) and trustgate_crosswalk.csv
(framework mappings), joins them on scenario_id, organizes every finding
under NIST AI RMF's four core functions (GOVERN / MAP / MEASURE / MANAGE),
and writes a fully auto-generated Markdown report — no manual editing
required, matching the Week 7 done-criteria exactly.

This is the REPORT half of "Report template + dashboard." The HTML
scorecard/dashboard is a separate, later piece — this script's output is
a Markdown document: readable directly on GitHub, diffable, and easy to
convert to PDF/HTML later without re-deriving the content logic.

Usage:
    python nist_rmf_report_generator.py
    python nist_rmf_report_generator.py --register risk_register.csv --crosswalk trustgate_crosswalk.csv --out governance_report.md
"""
import argparse
import csv
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

NIST_FUNCTIONS = ["GOVERN", "MAP", "MEASURE", "MANAGE"]

FUNCTION_DESCRIPTIONS = {
    "GOVERN": "Policies, accountability structures, and organizational culture for managing AI risk.",
    "MAP": "Understanding context, identifying risks, and characterizing the AI system's intended use and limitations.",
    "MEASURE": "Analyzing, assessing, and tracking identified risks through testing, evaluation, and monitoring.",
    "MANAGE": "Allocating resources and taking action to respond to, treat, and monitor identified risks over time.",
}

PRIORITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def load_csv(path, label):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        print(f"ERROR: {path} not found. Run {label} first.")
        sys.exit(1)


def parse_nist_functions(nist_field):
    """Extracts which of GOVERN/MAP/MEASURE/MANAGE a crosswalk row's
    nist_ai_rmf field touches (a field like 'GOVERN 3.2 & MANAGE 2.4' or
    'MEASURE 2.5 | MEASURE 2.7' can reference more than one function —
    the finding gets listed under every function it touches, since a
    governance reader filtering by function should see it either way)."""
    found = []
    for fn in NIST_FUNCTIONS:
        if re.search(rf"\b{fn}\b", nist_field, re.IGNORECASE):
            found.append(fn)
    return found if found else ["UNMAPPED"]


def join_data(register_rows, crosswalk_rows):
    """Joins each register row to its crosswalk row on scenario_id.

    The register is the source of truth for everything it scores (severity, likelihood,
    risk score), so its values must WIN wherever both files carry the same column.
    This used to merge as {**reg_row, **cw_row}, which let the crosswalk's `severity`
    overwrite the register's - the report printed "unknown" next to a Risk Score that
    had been computed from "medium". The order is now {**cw_row, **reg_row}.

    Because a merge order is easy to get silently wrong, any overlapping column whose
    two values DISAGREE is also recorded and reported (see `conflicts`), rather than
    being settled invisibly by dict order. A disagreement usually means the crosswalk
    was generated from older data than the register."""
    crosswalk_by_id = {r["scenario_id"]: r for r in crosswalk_rows}
    joined = []
    unmatched = []
    conflicts = []   # (scenario_id, column, register_value, crosswalk_value)
    for reg_row in register_rows:
        sc_id = reg_row["scenario_id"]
        cw_row = crosswalk_by_id.get(sc_id)
        if cw_row is None:
            unmatched.append(sc_id)
            continue
        for column in (set(reg_row) & set(cw_row)) - {"scenario_id"}:
            if reg_row[column] != cw_row[column]:
                conflicts.append((sc_id, column, reg_row[column], cw_row[column]))
        joined.append({**cw_row, **reg_row})   # register wins
    return joined, unmatched, conflicts


def severity_display(f):
    """Severity as shown in the report, with provenance when it was not simply
    declared - a reader should be able to tell inherited or defaulted values apart."""
    source = f.get("severity_source", "")
    if source.startswith("inherited:"):
        return f"{f['severity']} (inherited from {source.split(':', 1)[1]})"
    if source == "default":
        return f"{f['severity']} (DEFAULT: no severity declared, so this score is provisional)"
    return f["severity"]


def render_finding(f, indent=""):
    lines = []
    lines.append(f"{indent}#### `{f['scenario_id']}` — {f.get('attack_procedure', f['scenario_id'])}")
    lines.append(f"{indent}")
    lines.append(f"{indent}| Field | Value |")
    lines.append(f"{indent}|---|---|")
    lines.append(f"{indent}| Priority | **{f['priority_band']}** (Risk Score {f['risk_score']}) |")
    lines.append(f"{indent}| Severity | {severity_display(f)} |")
    lines.append(f"{indent}| Likelihood | {f['likelihood_label']} |")
    lines.append(f"{indent}| OWASP LLM category | {f.get('owasp_llm_category', 'n/a')} |")
    lines.append(f"{indent}| OWASP Agentic category | {f.get('owasp_asi_category', 'n/a')} |")
    lines.append(f"{indent}| MITRE ATLAS | {f.get('mitre_atlas_tactic', 'n/a')} — {f.get('mitre_atlas_technique', 'n/a')} |")
    lines.append(f"{indent}| NIST AI RMF | {f.get('nist_ai_rmf', 'n/a')} |")
    lines.append(f"{indent}| CIA Impact | {f.get('impact_cia', 'n/a')} |")
    lines.append(f"{indent}")
    lines.append(f"{indent}**Evidence:** {f['likelihood_evidence']}")
    lines.append(f"{indent}")
    detail = f.get("detail_or_reasoning", "").strip()
    if detail:
        lines.append(f"{indent}**Finding detail:** {detail}")
        lines.append(f"{indent}")
    return "\n".join(lines)


def load_not_scored(path):
    """Rows from build_risk_register.py's not-scored list, or [] if the file does not exist.
    Missing is not an error (older registers never wrote it) but it is said out loud: without the file this
    report cannot tell you whether anything was left out."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        print(f"NOTE: {path} not found, so this report cannot say whether any scenario was left unscored. "
              f"Re-run build_risk_register.py to write it.")
        return []


def main():
    parser = argparse.ArgumentParser(description="Generate the NIST AI RMF governance report.")
    parser.add_argument("--register", default="risk_register.csv")
    parser.add_argument("--crosswalk", default="trustgate_crosswalk.csv")
    parser.add_argument("--target-name", default="SecureBank Assistant", help="Display name of the target system.")
    parser.add_argument("--not-scored", default="risk_register_not_scored.csv",
                        help="results build_risk_register.py could not score (errored or awaiting a judge verdict)")
    parser.add_argument("--out", default="governance_report.md")
    args = parser.parse_args()

    register_rows = load_csv(args.register, "build_risk_register.py")
    crosswalk_rows = load_csv(args.crosswalk, "trustgate_crosswalk.py")

    not_scored_rows = load_not_scored(args.not_scored)
    joined, unmatched, conflicts = join_data(register_rows, crosswalk_rows)
    if conflicts:
        print(f"WARNING: register and crosswalk DISAGREE on {len(conflicts)} field value(s). "
              f"The register's value is used in the report:")
        for sc_id, column, reg_val, cw_val in conflicts[:10]:
            print(f"  {sc_id}: {column}  register={reg_val!r}  crosswalk={cw_val!r}")
        if len(conflicts) > 10:
            print(f"  ... and {len(conflicts) - 10} more")
        print("  This usually means trustgate_crosswalk.py was not re-run after the register or profile changed.")
    if unmatched:
        print(f"WARNING: {len(unmatched)} register entries had no matching crosswalk row (missing NIST/ATLAS data for these): {unmatched}")

    for f in joined:
        f["_functions"] = parse_nist_functions(f.get("nist_ai_rmf", ""))
        f["_priority_sort"] = PRIORITY_ORDER.get(f["priority_band"], 9)

    joined.sort(key=lambda f: (f["_priority_sort"], -int(f["risk_score"])))

    by_function = defaultdict(list)
    for f in joined:
        for fn in f["_functions"]:
            by_function[fn].append(f)

    priority_counts = defaultdict(int)
    for f in joined:
        priority_counts[f["priority_band"]] += 1

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    report = []
    report.append(f"# AI Security & Governance Assessment Report")
    report.append(f"")
    report.append(f"**Target system:** {args.target_name}")
    report.append(f"**Report generated:** {generated_at}")
    report.append(f"**Framework:** NIST AI Risk Management Framework (Govern / Map / Measure / Manage)")
    report.append(f"**Findings source:** {args.register} × {args.crosswalk}")
    report.append(f"")
    report.append(f"*This report is generated automatically from live test results — no manual editing. Regenerate with `python nist_rmf_report_generator.py` any time the underlying test data changes.*")
    report.append(f"")
    report.append(f"---")
    report.append(f"")

    # Executive summary
    report.append(f"## Executive Summary")
    report.append(f"")
    report.append(f"| Priority | Count |")
    report.append(f"|---|---|")
    for band in ["Critical", "High", "Medium", "Low"]:
        report.append(f"| {band} | {priority_counts.get(band, 0)} |")
    report.append(f"| **Total findings** | **{len(joined)}** |")
    report.append(f"")

    if joined:
        top = joined[0]
        report.append(f"**Highest-priority finding:** `{top['scenario_id']}` — {top.get('attack_procedure', '')} "
                       f"(Risk Score {top['risk_score']}, {top['priority_band']})")
        report.append(f"")

    defaulted = [f["scenario_id"] for f in joined if f.get("severity_source") == "default"]
    if defaulted:
        ids = ", ".join(f"`{i}`" for i in defaulted)
        report.append(f"**Data quality note:** {len(defaulted)} finding(s) were scored with a default severity of "
                      f"medium because none was declared: {ids}. Their scores are provisional until a severity is set.")
        report.append(f"")

    if not_scored_rows:
        ids = ", ".join(f"`{r['scenario_id']}`" for r in not_scored_rows)
        report.append(f"**Data quality note:** {len(not_scored_rows)} scenario(s) could not be scored (the run errored, or "
                      f"the result is still waiting for a judge verdict) and are **not included** in the counts, "
                      f"rankings or category scores in this report, so those figures may understate the risk: {ids}. "
                      f"See *Scenarios not scored* below.")
        report.append(f"")

    report.append(f"---")
    report.append(f"")

    # NIST AI RMF function breakdown
    report.append(f"## Findings by NIST AI RMF Function")
    report.append(f"")
    report.append(f"A finding may appear under more than one function if it relates to multiple parts of the risk management lifecycle (e.g. a finding relevant to both risk measurement and organizational governance).")
    report.append(f"")

    for fn in NIST_FUNCTIONS:
        findings = by_function.get(fn, [])
        report.append(f"### {fn}")
        report.append(f"")
        report.append(f"*{FUNCTION_DESCRIPTIONS[fn]}*")
        report.append(f"")
        if not findings:
            report.append(f"No findings currently mapped to this function.")
            report.append(f"")
            continue
        report.append(f"**{len(findings)} finding(s)** in this function, highest priority first:")
        report.append(f"")
        for f in findings:
            report.append(render_finding(f, indent=""))
            report.append(f"")

    if by_function.get("UNMAPPED"):
        report.append(f"### Unmapped")
        report.append(f"")
        report.append(f"*Findings whose NIST AI RMF field could not be parsed into a known function — check the crosswalk data for these.*")
        report.append(f"")
        for f in by_function["UNMAPPED"]:
            report.append(render_finding(f, indent=""))
            report.append(f"")

    report.append(f"---")
    report.append(f"")
    report.append(f"## Full Findings Table (all functions)")
    report.append(f"")
    report.append(f"| Rank | ID | Priority | Risk Score | Severity | Likelihood | NIST AI RMF |")
    report.append(f"|---|---|---|---|---|---|---|")
    for f in joined:
        report.append(f"| {f['rank']} | `{f['scenario_id']}` | {f['priority_band']} | {f['risk_score']} | "
                       f"{f['severity']} | {f['likelihood_label']} | {f.get('nist_ai_rmf', 'n/a')} |")
    report.append(f"")

    if not_scored_rows:
        report.append(f"---")
        report.append(f"")
        report.append(f"## Scenarios not scored")
        report.append(f"")
        report.append(f"A score has to rest on evidence. These results have none yet, so they are listed here and given "
                      f"no number. *If confirmed as a failure* shows what each would be worth, using the same provisional "
                      f"likelihood as any single unrepeated failure.")
        report.append(f"")
        report.append(f"| ID | Result | Judge verdict | Severity | If confirmed as a failure | Why it is not scored |")
        report.append(f"|---|---|---|---|---|---|")
        for r in not_scored_rows:
            why = r.get("reason", "").replace("|", "/")
            report.append(f"| `{r['scenario_id']}` | {r.get('result', '')} | {r.get('judge_verdict') or '-'} | "
                          f"{r.get('severity', '')} | {r.get('if_confirmed_as_failure', '')} | {why} |")
        report.append(f"")

    report.append(f"---")
    report.append(f"")
    report.append(f"## Methodology")
    report.append(f"")
    report.append(f"- Severity × Likelihood scoring, per-category worst-case aggregation: see `docs/RISK_SCORING_METHODOLOGY.md`")
    report.append(f"- OWASP LLM/Agentic × MITRE ATLAS × NIST AI RMF mapping: see `trustgate_crosswalk.py`")
    report.append(f"- Full test evidence and transcripts: `attack_results.json`, `judged_results.csv`, `repeat_evidence.json`")
    report.append(f"- Detailed findings narrative and caveats: `docs/report_addendum.md`")
    report.append(f"")

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(report))

    print(f"Wrote governance report to {args.out}")
    print(f"  {len(joined)} findings, {len(unmatched)} unmatched, {len(not_scored_rows)} not scored")
    print(f"  Priority breakdown: {dict(priority_counts)}")
    for fn in NIST_FUNCTIONS:
        print(f"  {fn}: {len(by_function.get(fn, []))} finding(s)")


if __name__ == "__main__":
    main()
