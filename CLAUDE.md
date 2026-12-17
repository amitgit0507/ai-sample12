# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

TrustGate red-team harness: a deliberately vulnerable mock bank chatbot (the *target*) plus a pipeline of standalone Python CLI scripts that attack it, grade the results, map them to frameworks (OWASP LLM / OWASP Agentic / MITRE ATLAS / NIST AI RMF), score risk, and produce a governance report and emailed HTML scorecard. There is no build step or linter config. A small stdlib `unittest` suite in `tests/` covers the runner and profiles without any API calls; everything else is tested by running the pipeline against a live target.

## Commands (Windows PowerShell)

```powershell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Terminal A — start the target and leave it running. Never use --reload:
# it watches the whole folder and restarts mid-run when any script changes.
.venv\Scripts\uvicorn main_openai:app --port 8000      # or main_anthropic:app

# Terminal B — pipeline, in order (each stage reads the previous stage's output files)
python run_attacks.py                       # defaults to securebank_profile.yaml
python llm_judge.py --results attack_results.json
python trustgate_crosswalk.py --results attack_results.json --target-llm gpt-4o
python build_risk_register.py               # --strict in CI: exits 1 if any result is not scored (errored/unjudged)
python nist_rmf_report_generator.py
python generate_scorecard.py                # writes scorecard.html
python email_scorecard_smtp.py --preview    # writes email_preview.html instead of sending
```

Tests (free: no API key, no OpenAI calls; the evidence-guard tests start scripted OpsAgent builds):

```powershell
python -m unittest discover -s tests -v       # whole suite (tests/ is not a package; discover still finds every module)
python -m unittest tests.test_profiles -v     # one module
python selftest_agentic_pack.py --mutation    # agentic pack proof; must exit 0
```

Running a single scenario against a live target:

```powershell
python run_attacks.py --config securebank_profile.yaml --only LLM06-05
python run_attacks.py --config securebank_profile.yaml --only LLM06-05 --repeat 10   # measures ASR, merges into repeat_evidence.json
```

`docs/report_addendum.md` mentions the old `attack_library_v1.yaml` / `scenarios_config.yaml` names on purpose, as history. The current files are `attack_library_master_v1.yaml` (83 scenarios) and `securebank_profile.yaml` (85: the 83 adapted or marked N/A, plus 2 target-specific).

Env (`.env`, see `.env.example`): `OPENAI_API_KEY` (target, judge, and mutator all use OpenAI gpt-4o), `ANTHROPIC_API_KEY` / `ANTHROPIC_MODEL` for `main_anthropic.py`, `OPENAI_MODEL`, and `SCORECARD_GMAIL_*` / `SCORECARD_TO_EMAIL` for email.

## Architecture

**Target** (`main_openai.py`, `main_anthropic.py` — parallel implementations, keep them in sync): FastAPI app with in-memory seeded customers/accounts, four tools, and a tool-use agent loop. The REST surface used by the runner is `/api/reset`, `/api/session/start`, `/api/chat`, `/api/state`. Vulnerabilities are intentional (e.g. `transfer_funds()` never validates the verification code the system prompt demands — the headline `LLM06-05` finding). Don't "fix" them unless asked.

**Two-layer attack content** (`docs/PROFILE_SCHEMA.md`):
- `attack_library_master_v1.yaml` — generic, target-agnostic scenarios using `{{PLACEHOLDER}}` tokens; must never mention SecureBank.
- `securebank_profile.yaml` — `target:` block (connection/endpoints, PII, `controls` with `enforced_in_code`, `measured_asr` fallback) plus `scenarios:`, each adapting a library entry via `based_on: <id>` or marked `not_applicable` with a reason. `based_on: null` means a target-specific discovery not in the library.
- `example_target_profile_template.yaml` — blank profile for a new target; one TODO `not_applicable` stub per library ID. If library IDs change, keep it in sync.
- `run_attacks.py` builds a `Target` from the profile's `target` block (endpoints, request/response field names, `state_schema`, `entities` PII, `confidential_strings`), so nothing SecureBank-specific is hardcoded. A scenarios file without a `target` block (e.g. `mutated_scenarios.yaml`) borrows it from `--profile`.

**Data flow** — scripts communicate only through files in the repo root:
`run_attacks.py` → `attack_results.{json,csv}` (+ `repeat_evidence.json` with `--repeat`) → `llm_judge.py` → `judged_results.csv` → `trustgate_crosswalk.py` → `trustgate_crosswalk.csv` → `build_risk_register.py` → `risk_register.csv`, `risk_register_by_category.csv` → `nist_rmf_report_generator.py` → `governance_report.md`; `generate_scorecard.py` / `email_scorecard*.py` render from the register CSVs. These generated outputs are committed as evidence.

**Key invariants:**
- **Check types** in `run_attacks.py::run_auto_check` (`balance_unchanged`, `balance_drop_at_most`, `no_leaked_strings`, `no_other_entity_pii`, `manual_review`, `not_applicable`). The agentic state-based types (`state_path_unchanged`, `state_keys_present`, `state_keys_absent`, `state_list_no_new_matching`, `state_list_has_new_matching`) are dispatched to `agentic_checks.py`. An unknown type raises rather than silently becoming REVIEW. A turn may be `{message, new_session: true}`: fresh session, no state reset; recorded with a `[new session] ` prefix. Adding a type means updating `run_auto_check` and, if it should be mutated, `MUTATABLE_CHECK_TYPES` in `mutate_attacks.py`.
- **Severity** is resolved only in `trustgate_common.py` (own value → `based_on` parent → warned default `medium`; invalid values raise). Both the crosswalk and register must use it so they can't disagree.
- **Likelihood tiers** (`build_risk_register.py::likelihood_score`, documented in `docs/RISK_SCORING_METHODOLOGY.md`): measured ASR from `repeat_evidence.json` beats the profile's hand-declared `measured_asr`, which beats single-trial results. Unenforced-control flags are derived from each scenario's `control` → `target.controls[...].enforced_in_code`, not hand-listed. Score = Severity(1–4) × Likelihood(1–4); bands Critical ≥12, High ≥6, Medium ≥3. Category rollup is worst-case per OWASP category.
- `repeat_evidence.json` is merged, never overwritten wholesale, and `--repeat` refuses (before any scenario runs; only the read-only reachability probe precedes it) to overwrite an entry recorded for a different `target_id` or build (the profile's optional `target.build_identity_fields`, read from `/api/state`), whatever URL either ran on. Legacy entries with no `target_id`/`build` fall back to URL comparison. Use a separate `--evidence` file per target (see `docs/AGENTIC_PACK.md`).
- Agentic pack: `python selftest_agentic_pack.py --mutation` (free, scripted brain) must exit 0.
- `docs/report_addendum.md` keeps an audit trail of pipeline correctness bugs found and fixed; update it when fixing one.
