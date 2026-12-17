#!/usr/bin/env python3
"""
Logic shared by more than one TrustGate script.

Why this file exists: severity used to be decided in TWO places with TWO different
fallbacks - build_risk_register.py fell back to "medium" and trustgate_crosswalk.py
fell back to "unknown". For an adapted variant like LLM01-06b (no severity of its own),
the register scored it as medium while the crosswalk reported "unknown", and the
governance report printed one next to a score computed from the other. Two
implementations of one rule will drift apart; one implementation cannot.

The rule (applied in this order):
  1. the scenario's OWN `severity`                       -> source "library" or "profile"
  2. the severity of its library parent via `based_on`   -> source "library" (same ID)
                                                            or "inherited:<PARENT-ID>"
  3. a default of "medium"                               -> source "default"  (always warned about)

A severity value that is not one of low/medium/high/critical raises an error rather
than being passed along - a typo like "critcal" must not turn into a silent default
or an unexplained crash further down the pipeline.
"""

VALID_SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_SEVERITY = "medium"


def _validated(value, scenario_id):
    normalized = str(value).strip().lower()
    if normalized not in VALID_SEVERITIES:
        raise ValueError(
            f"Scenario {scenario_id!r} has invalid severity {value!r}. "
            f"Must be one of {', '.join(VALID_SEVERITIES)}."
        )
    return normalized


def resolve_severity(scenario_id, scenario, library_by_id):
    """Returns (severity, source) for one scenario.

    `scenario` is the dict being resolved (a library entry or a profile entry);
    `library_by_id` maps scenario ID -> library entry. `source` says where the
    value came from: "library", "profile", "inherited:<PARENT-ID>" or "default".
    """
    is_library_entry = scenario is library_by_id.get(scenario_id)

    own = scenario.get("severity")
    if own is not None:
        return _validated(own, scenario_id), ("library" if is_library_entry else "profile")

    parent_id = scenario.get("based_on") or scenario_id
    parent = library_by_id.get(parent_id)
    if parent is not None and parent is not scenario and parent.get("severity") is not None:
        severity = _validated(parent["severity"], parent_id)
        # Same-ID adaptation (the normal case) is just "the library's value";
        # only a DIFFERENT parent ID is worth calling out as inherited.
        return severity, ("library" if parent_id == scenario_id else f"inherited:{parent_id}")

    return DEFAULT_SEVERITY, "default"


def build_severity_index(library_by_id, profile_by_id):
    """{scenario_id: (severity, source)} for every library and profile scenario.
    A profile entry takes precedence over the library entry with the same ID."""
    index = {sid: resolve_severity(sid, sc, library_by_id) for sid, sc in library_by_id.items()}
    for sid, sc in profile_by_id.items():
        index[sid] = resolve_severity(sid, sc, library_by_id)
    return index


def warn_defaulted_severity(scenario_ids, script_name):
    """Loud, specific warning for scenarios scored with the guessed default."""
    if not scenario_ids:
        return
    ids = ", ".join(sorted(scenario_ids))
    print(f"WARNING [{script_name}]: severity DEFAULTED to '{DEFAULT_SEVERITY}' for "
          f"{len(scenario_ids)} scenario(s): {ids}")
    print("  These declare no severity and have no `based_on` library parent to inherit one from,")
    print("  so their risk scores rest on a guessed value. Add `severity:` to each in the profile.")
