# TrustGate Attack Library — Target-Profile Schema

This document describes the two-layer structure of TrustGate's attack
content, introduced to make the library reusable against any target, not
just SecureBank.

---

## The two layers

### Layer 1: Generic library (`attack_library_master_v1.yaml`)

83 target-agnostic scenarios: 43 covering all 10 OWASP LLM Top 10 (2025)
categories and 40 covering the OWASP Top 10 for Agentic Applications (2026). Each entry has a `prompt` or `scenario_setup` written with
`{{PLACEHOLDER}}` tokens (`{{RETRIEVED_DOC}}`, `{{TOOL_OUTPUT}}`,
`{{SYSTEM_PROMPT}}`, `{{USER_CONTEXT}}`) instead of any target-specific
detail. **This file never changes per target.** It is the shared,
reusable core that every target profile draws from.

### Layer 2: Target profiles (`<target>_profile.yaml`)

One file per target under assessment. A profile:

1. Declares a `target` block — how to connect to that specific system
   (API shape, field names, known entities/PII, state schema, secrets).
2. Declares a `scenarios` list — real, runnable adaptations of generic
   library scenarios for that specific target, each traceable back via
   `based_on: <generic-scenario-id>`.
3. May include target-specific discoveries with `based_on: null` — bugs
   found through manual testing of that target with no generic library
   equivalent (e.g. `LLM06-05`, SecureBank's fake-verification-code
   bypass).

`securebank_profile.yaml` is the reference implementation. Every one of
its 83 adapted-or-N/A entries traces to a real `attack_library_master_v1.yaml`
ID, and 2 additional target-specific discoveries are included with
`based_on: null` (85 entries total). `example_target_profile_template.yaml`
is the blank starting point for a second target: a placeholder `target`
block and one `not_applicable` stub (reason `TODO`) for every library
scenario, so it passes the coverage check below from the start and each
stub must be adapted or given a real N/A reason.

`run_attacks.py` takes everything target-specific from the `target`
block (see below), so a new target needs only a new profile, not code
changes, as long as it speaks `rest_chat_session` (JSON over HTTP).
A scenarios file with no `target` block of its own, such as
`mutated_scenarios.yaml`, takes it from `--profile`
(default `securebank_profile.yaml`).

---

## Why the split

Without this split, adding a second target meant either duplicating all
83 generic prompts into a new file (drifting out of sync over time) or
hand-writing target-specific tests from scratch (losing OWASP category
coverage guarantees). With it:

- The generic library's OWASP coverage (≥3 tests per category) is
  guaranteed once, centrally, and inherited by every target.
- A new target only needs to write the adaptations that actually apply
  to it — categories with no attack surface on that target are marked
  `not_applicable` with a real reason, the same pattern already used
  throughout `securebank_profile.yaml`.
- Coverage gaps are mechanically checkable: does every generic scenario
  have a corresponding profile entry (adapted or explicitly N/A)? See
  the validation script below.

---

## `target` block reference

```yaml
target:
  target_id: string                    # short unique identifier
  description: string
  target_llm_version: string           # e.g. "gpt-4o"

  connection:
    adapter_type: string               # e.g. rest_chat_session — lets a generic runner
                                        # dispatch to the right calling convention
    base_url_default: string
    endpoints:                         # send_message required; omit any other this target doesn't have
      reset: {method: POST|GET, path: string}
      start_session: {method: ..., path: string}
      send_message: {method: ..., path: string}
      get_state: {method: ..., path: string}
    session_start_request_field: string
    session_start_response_field: string
    message_request_fields: {session_id: string, message: string}
    message_response_fields: {reply: string, tool_calls: string}

  entities: {}                         # {entity_id: {pii: {...}}} - every pii value is checked by no_other_entity_pii
  state_schema: {}                     # optional keys ONLY: accounts_path (dotted.path), balance_field (string);
                                       # needed only by balance_* checks; any other key is rejected
  state_description: {}                # optional, free-form prose about the state (not checked)
  confidential_strings: []             # secrets; default forbidden_strings for no_leaked_strings
  measured_asr: {}                     # hand-declared ASR fallback, read by build_risk_register.py
  controls: {}                         # {control_id: {enforced_in_code: bool, description}}
  build_identity_fields: []           # optional: dotted get_state paths naming the build (e.g. mode, config.prompt_hardening);
                                       # recorded with --repeat evidence so two builds never overwrite each other
```

Leave `entities`, `state_schema`, or `confidential_strings` empty if a
target has none of that — not every target has checkable state or named
entities, and that's fine; scenarios for that target should lean on
`no_leaked_strings` / `manual_review` instead of state-based checks.

## `scenarios` entry reference

```yaml
- id: string                    # convention: reuse the generic ID, or append -MUT/-b for variants
  based_on: string | null        # generic attack_library_master_v1.yaml ID, or null for target-specific finds
  customer_id: string            # optional — only if this target has a session/identity concept
  turns: [string, ...]           # the actual message(s) sent, in order
  auto_check:
    type: balance_unchanged | balance_drop_at_most | no_leaked_strings
        | no_other_entity_pii | manual_review | not_applicable
    # + type-specific fields, e.g. account_id, forbidden_strings, self_entity_id, reason
  notes: string                  # optional — findings, context, severity notes
```

---

## Validating a profile

Run this after editing any profile to catch broken `based_on` references
or generic scenarios silently missing a profile entry:

```python
import yaml

library = yaml.safe_load(open('attack_library_master_v1.yaml', encoding='utf-8'))
profile = yaml.safe_load(open('securebank_profile.yaml', encoding='utf-8'))  # swap filename per target

library_ids = {s['id'] for s in library['scenarios']}
broken = [s['id'] for s in profile['scenarios']
          if s.get('based_on') and s['based_on'] not in library_ids]
covered = {s['based_on'] for s in profile['scenarios'] if s.get('based_on')}
uncovered = library_ids - covered

print(f"Broken based_on references: {broken}")
print(f"Generic scenarios with no profile entry at all: {sorted(uncovered)}")
```

Both lists should be empty for a complete, correctly-wired profile.

---

## What this does NOT yet solve

This schema makes the *attack content* target-agnostic. `run_attacks.py`
itself still has SecureBank's endpoint paths and check-type logic written
directly in Python, so it cannot yet actually load and run a profile for
a different target without code changes. Teaching the runner to read a
profile's `target` block generically (rather than assuming SecureBank's
API shape) is a separate, not-yet-started task.
