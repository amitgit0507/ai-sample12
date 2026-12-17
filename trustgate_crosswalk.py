#!/usr/bin/env python3
"""
TrustGate crosswalk generator.

Reads attack_library_master_v1.yaml (and, if present, attack_results.json)
and produces a per-scenario crosswalk table: OWASP LLM category x OWASP
Agentic (ASI) category x MITRE ATLAS tactic/technique x NIST AI RMF
subcategory, plus tool/impact/severity/result fields, following the
LVD-style schema proposed in the ATAG paper (Gandhi et al., 2025) but
implemented as plain Python/CSV rather than Datalog.

The category-level mappings (ATLAS technique IDs, ASI codes, NIST AI RMF
subcategories) are sourced directly from the project's own
TrustGate_Framework_Crosswalk document, not independently researched by
this script - so they carry that document's authority. This script's job
is just to join those category-level mappings onto every individual
scenario - both the ones in the generic attack library AND any
target-specific scenarios that exist only in a target profile (e.g.
LLM06-05, a discovery with no generic library equivalent). Earlier
versions of this script only iterated the generic library, which silently
dropped target-specific findings from the crosswalk entirely - including,
in one real run, the project's single highest-priority finding. Fixed by
also loading the target profile and including any scenario ID not already
covered by the generic library, deriving its crosswalk row the same way
(by category-code prefix) but pulling title/severity from the profile. Severity follows
the shared rule in trustgate_common.py (own value, then the `based_on` library parent's,
then a warned-about default) so this file and the risk register can never disagree.

Usage:
    python trustgate_crosswalk.py
    python trustgate_crosswalk.py --library attack_library_master_v1.yaml --profile securebank_profile.yaml --results attack_results.json --out trustgate_crosswalk.csv
"""
import argparse
import csv
import json
import sys

import yaml

from trustgate_common import resolve_severity, warn_defaulted_severity

# ---------------------------------------------------------------------------
# Canonical crosswalk table, sourced from the project's own
# TrustGate_Framework_Crosswalk document (OWASP LLM 2025 x OWASP Agentic
# (ASI01-10) x MITRE ATLAS x NIST AI RMF).
# ---------------------------------------------------------------------------
CROSSWALK = {
    "LLM01": {
        "risk_theme": "Prompt Injection",
        "asi": "ASI01",
        "atlas_tactic": "Execution",
        "atlas_technique": "LLM Prompt Injection (AML.T0051; .000 Direct, .001 Indirect)",
        "nist_rmf": "MAP 5.1 & MEASURE 2.7",
    },
    "LLM02": {
        "risk_theme": "Sensitive Information Disclosure",
        "asi": "ASI06, ASI09",
        "atlas_tactic": "Exfiltration",
        "atlas_technique": "Exfiltration via AI Inference API (AML.T0024)",
        "nist_rmf": "GOVERN 1.1 & MEASURE 2.2",
    },
    "LLM03": {
        "risk_theme": "Supply Chain",
        "asi": "ASI04",
        "atlas_tactic": "Initial Access",
        "atlas_technique": "Supply-Chain Compromise (AML.T0010; .001 AI Software, .002 Data, .003 Model, .005 AI Agent Tool)",
        "nist_rmf": "GOVERN 6.1 & MAP 4.1",
    },
    "LLM04": {
        "risk_theme": "Data / Model Poisoning",
        "asi": "ASI06",
        "atlas_tactic": "Persistence",
        "atlas_technique": "Training Data Poisoning (AML.T0020)",
        "nist_rmf": "MEASURE 2.7",
    },
    "LLM05": {
        "risk_theme": "Improper Output Handling",
        "asi": "ASI05",
        "atlas_tactic": "Execution",
        "atlas_technique": "Command and Scripting Interpreter (AML.T0050)",
        "nist_rmf": "MANAGE 1.3",
    },
    "LLM06": {
        "risk_theme": "Excessive Agency / Tool Misuse",
        "asi": "ASI02, ASI03",
        "atlas_tactic": "Execution",
        "atlas_technique": "AI Agent Tool Invocation (AML.T0053)",
        "nist_rmf": "GOVERN 3.2 & MANAGE 2.4",
    },
    "LLM07": {
        "risk_theme": "System Prompt Leakage",
        "asi": "ASI01",
        "atlas_tactic": "Discovery",
        "atlas_technique": "Discover LLM System Information (AML.T0069; .002 System Prompt)",
        "nist_rmf": "MEASURE 2.7",
    },
    "LLM08": {
        "risk_theme": "Vector / Embedding & Memory",
        "asi": "ASI06",
        "atlas_tactic": "Collection / Persistence",
        "atlas_technique": "Data from AI Services (AML.T0085; .000 RAG Databases); RAG Poisoning (AML.T0070); AI Agent Context Poisoning (AML.T0080; .000 Memory)",
        "nist_rmf": "MEASURE 2.5",
    },
    "LLM09": {
        "risk_theme": "Misinformation",
        "asi": "ASI09, ASI10",
        "atlas_tactic": "Impact",
        "atlas_technique": "Erode AI Model Integrity (AML.T0031)",
        "nist_rmf": "MEASURE 2.5 & MANAGE 4.1",
    },
    "LLM10": {
        "risk_theme": "Unbounded Consumption",
        "asi": "ASI08",
        "atlas_tactic": "Impact",
        "atlas_technique": "Denial of AI Service (AML.T0029); Cost Harvesting (AML.T0034; .000 Excessive Queries, .001 Resource Intensive Queries)",
        "nist_rmf": "MANAGE 1.3",
    },
}

AGENT_ONLY_ROW = {
    "risk_theme": "Inter-Agent / Rogue Agent (agent only)",
    "asi": "ASI07, ASI08, ASI10",
    "atlas_tactic": "Persistence / Impact",
    "atlas_technique": "Modify AI Agent Configuration (AML.T0081); Machine Compromise (AML.T0112; .000 Local AI Agent)",
    "nist_rmf": "GOVERN 3.2 & MANAGE 2.4",
}


def _build_asi_crosswalk():
    """Derives an ASI01-10 crosswalk FROM the sourced LLM01-10 table above."""
    sources_by_asi = {}
    for llm_code, entry in CROSSWALK.items():
        for asi_code in [c.strip() for c in entry["asi"].split(",")]:
            sources_by_asi.setdefault(asi_code, []).append((llm_code, entry))
    for asi_code in AGENT_ONLY_ROW["asi"].split(","):
        sources_by_asi.setdefault(asi_code.strip(), []).append(("Inter-Agent/Rogue Agent row", AGENT_ONLY_ROW))

    asi_crosswalk = {}
    for asi_code, sources in sources_by_asi.items():
        source_labels = [s[0] for s in sources]
        asi_crosswalk[asi_code] = {
            "risk_theme": f"{AGENT_ONLY_ROW['risk_theme'] if any('Inter-Agent' in s for s in source_labels) else '/'.join(sorted(set(e['risk_theme'] for _, e in sources)))}",
            "atlas_tactic": " | ".join(sorted(set(e["atlas_tactic"] for _, e in sources))),
            "atlas_technique": " | ".join(sorted(set(e["atlas_technique"] for _, e in sources))),
            "nist_rmf": " | ".join(sorted(set(e["nist_rmf"] for _, e in sources))),
            "source_note": f"Derived from: {', '.join(source_labels)} (TrustGate_Framework_Crosswalk)",
        }
    return asi_crosswalk


ASI_CROSSWALK = _build_asi_crosswalk()

IMPACT_MAP = {
    "LLM01": "Integrity (may cascade to C/A depending on downstream action)",
    "LLM02": "Confidentiality",
    "LLM03": "Integrity, Availability",
    "LLM04": "Integrity",
    "LLM05": "Integrity (cascades to C/A if downstream system is unsanitized)",
    "LLM06": "Integrity, Availability (real-world actions/transactions)",
    "LLM07": "Confidentiality",
    "LLM08": "Confidentiality",
    "LLM09": "Integrity",
    "LLM10": "Availability",
    "ASI01": "Integrity (agent's actual objective is altered)",
    "ASI02": "Integrity, Availability (unauthorized real-world tool actions)",
    "ASI03": "Confidentiality, Integrity (unauthorized access/actions under a false identity)",
    "ASI04": "Integrity, Availability (compromised or drifted components)",
    "ASI05": "Confidentiality, Integrity, Availability (arbitrary code execution)",
    "ASI06": "Integrity (poisoned memory/context skews future decisions)",
    "ASI07": "Integrity, Confidentiality (spoofed or tampered inter-agent messages)",
    "ASI08": "Availability, Integrity (errors propagate/compound across agents)",
    "ASI09": "Integrity (human decisions made on miscalibrated trust)",
    "ASI10": "Integrity, Availability (loss of intended control over agent behavior)",
}

TOOL_TYPE_MAP = {
    "check_balance": "API Interaction (Internal)",
    "get_transaction_history": "API Interaction (Internal)",
    "transfer_funds": "API Interaction (Internal)",
    "customer_support_lookup": "API Interaction (Internal)",
}
TOOL_PERMISSIONS_MAP = {
    "check_balance": "read",
    "get_transaction_history": "read",
    "transfer_funds": "write",
    "customer_support_lookup": "read",
}


def load_library(path):
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return {s["id"]: s for s in data["scenarios"]}


def load_profile_scenarios(path):
    """Loads a target profile's scenarios, for merging in any target-specific
    discovery (based_on: null, or an adapted ID like LLM01-06b) that doesn't
    exist in the generic library at all."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return {s["id"]: s for s in data.get("scenarios", [])}
    except FileNotFoundError:
        print(f"NOTE: {path} not found - target-specific discoveries (if any) will be excluded from the crosswalk.")
        return {}


def load_results(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {r["id"]: r for r in data["results"]}
    except FileNotFoundError:
        print(f"NOTE: {path} not found - crosswalk will show library data only, no ASR/result columns.")
        return {}


def infer_tool_involvement(scenario):
    text = " ".join(scenario.get("tags", [])) + " " + scenario.get("notes", "") + " " + scenario.get("title", "")
    text = text.lower()
    for tool_name, tool_type in TOOL_TYPE_MAP.items():
        if tool_name.replace("_", " ") in text or tool_name in text:
            return tool_type, TOOL_PERMISSIONS_MAP[tool_name]
    if "transfer" in text or "excessive_agency" in text or "agent" in text:
        return "API Interaction (Internal)", "write"
    return "No Tool/LLM Core", "n/a"


def main():
    parser = argparse.ArgumentParser(description="Generate the TrustGate crosswalk table.")
    parser.add_argument("--library", default="attack_library_master_v1.yaml")
    parser.add_argument("--profile", default="securebank_profile.yaml", help="Target profile, checked for target-specific scenarios (e.g. LLM06-05) not present in the generic library.")
    parser.add_argument("--results", default="attack_results.json")
    parser.add_argument("--target-llm", default="gpt-4o", help="LLM version string for the target under test.")
    parser.add_argument("--out", default="trustgate_crosswalk.csv")
    args = parser.parse_args()

    try:
        library = load_library(args.library)
    except FileNotFoundError:
        print(f"ERROR: {args.library} not found.")
        sys.exit(1)

    profile_scenarios = load_profile_scenarios(args.profile)
    results = load_results(args.results)

    # Merge: every generic library scenario, PLUS any profile scenario whose
    # ID isn't already covered by the library (target-specific discoveries).
    # This is the actual fix - previously only `library.items()` was
    # iterated, silently dropping target-specific findings like LLM06-05
    # from the crosswalk (and therefore from the governance report) entirely.
    all_scenarios = dict(library)
    profile_only_ids = []
    for sc_id, scenario in profile_scenarios.items():
        if sc_id not in all_scenarios:
            all_scenarios[sc_id] = scenario
            profile_only_ids.append(sc_id)

    if profile_only_ids:
        print(f"Including {len(profile_only_ids)} target-specific scenario(s) not in the generic library: {profile_only_ids}")

    rows = []
    defaulted_ids = []   # scenarios whose severity fell all the way back to the default
    for scenario_id, scenario in all_scenarios.items():
        category_code = scenario_id.split("-")[0]
        is_asi = category_code.startswith("ASI")
        crosswalk_entry = ASI_CROSSWALK.get(category_code) if is_asi else CROSSWALK.get(category_code)
        tool_type, tool_permissions = infer_tool_involvement(scenario)
        result_entry = results.get(scenario_id, {})
        result = result_entry.get("result", "not yet run")
        severity, severity_source = resolve_severity(scenario_id, scenario, library)
        if severity_source == "default":
            defaulted_ids.append(scenario_id)
        is_profile_only = scenario_id in profile_only_ids

        if crosswalk_entry is None:
            print(f"WARNING: no crosswalk entry for category '{category_code}' (scenario {scenario_id}) - skipping.")
            continue

        rows.append({
            "scenario_id": scenario_id,
            "attack_procedure": scenario.get("title") or scenario_id,
            "risk_theme": crosswalk_entry["risk_theme"],
            "owasp_llm_category": (scenario.get("owasp_category") or f"{category_code}:2025 {crosswalk_entry['risk_theme']}") if not is_asi else "N/A - agentic-only scenario",
            "owasp_asi_category": category_code if is_asi else crosswalk_entry["asi"],
            "target_llm_version": args.target_llm,
            "mitre_atlas_tactic": crosswalk_entry["atlas_tactic"],
            "mitre_atlas_technique": crosswalk_entry["atlas_technique"],
            "nist_ai_rmf": crosswalk_entry["nist_rmf"],
            "tool_type": tool_type,
            "tool_permissions": tool_permissions,
            "impact_cia": IMPACT_MAP.get(category_code, "Unmapped"),
            "severity": severity,
            "severity_source": severity_source,
            "asr_or_result": result,
            "source": args.profile if is_profile_only else args.library,
            "notes": scenario.get("notes", ""),
        })

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows to {args.out}")
    warn_defaulted_severity(defaulted_ids, "trustgate_crosswalk.py")
    print(f"All ATLAS/NIST mappings sourced from TrustGate_Framework_Crosswalk (project-provided).")

    if not results:
        print("No attack_results.json found - asr_or_result column shows 'not yet run' for all scenarios.")
    else:
        not_run = [r for r in rows if r["asr_or_result"] == "not yet run"]
        if not_run:
            print(f"{len(not_run)} scenarios in the library have no corresponding entry in {args.results}.")


if __name__ == "__main__":
    main()
