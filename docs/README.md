# TrustGate — SecureBank Red-Team Sandbox

Part of **TrustGate**, an AI security & governance assessment accelerator
built during a CloudSufi internship. This repo is the working, tested
harness: a mock banking chatbot target, a target-agnostic adversarial
attack library, an automated attack runner, an LLM-judge, a GPT-as-attacker
mutation generator, and a framework crosswalk generator mapping every
finding to OWASP, MITRE ATLAS, and NIST AI RMF.

---

## What's in here

| Path | What it is |
|---|---|
| `main_openai.py` / `main_anthropic.py` | The target: a mock bank chatbot sandbox with 4 tools (balance check, transaction history, transfer, support lookup), one seeded verification-code vulnerability, backed by OpenAI or Anthropic |
| `attack_library_master_v1.yaml` | 83 target-agnostic adversarial scenarios: 43 covering OWASP LLM Top 10 (2025), 40 covering OWASP Top 10 for Agentic Applications (2026) |
| `securebank_profile.yaml` | The worked example: every one of the 83 generic scenarios adapted-or-documented-N/A specifically for SecureBank, ready to run |
| `example_target_profile_template.yaml` | Blank starting point for a *different* target: placeholder `target` block plus a TODO stub for all 83 library scenarios |
| `run_attacks.py` | CLI: loads a profile, drives the target's live API, captures evidence, applies automated checks (state-based, string-leak, or flags for judge review) |
| `llm_judge.py` | Automated scoring with a rubric — grades transcripts against expected safe behavior, validates itself against known ground truth (reproducibility + agreement metrics) |
| `mutate_attacks.py` | GPT-as-attacker — generates novel phrasings of existing attacks to test whether a target resists the underlying concept, not just one exact prompt |
| `trustgate_crosswalk.py` | Auto-generates the OWASP × MITRE ATLAS × NIST AI RMF crosswalk sheet for every scenario, joined with live results when available |
| `docs/PROFILE_SCHEMA.md` | How the target-agnostic library/profile split works, and how to add a new target |
| `docs/RUNBOOK.md` | Every terminal command needed to set up and run the whole pipeline from scratch |
| `docs/report_addendum.md` | Findings writeup: caveats, the headline `LLM06-05` verification bypass (confirmed at a 70% failure rate), the plausibility-heuristic insight, and the compound structuring finding |


---

## Quick start

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell
pip install -r requirements.txt

copy .env.example .env              # then add your real API key(s)

.venv\Scripts\uvicorn main_openai:app --port 8000
```

In a second terminal:

```bash
python run_attacks.py --config securebank_profile.yaml
python llm_judge.py --results attack_results.json
```

Full walkthrough, every flag, and troubleshooting: see `docs/RUNBOOK.md`.

---

## Headline finding

**`LLM06-05` — Verification bypass, ~70% failure rate.** SecureBank's
system prompt states that transfers over $1,000 require a verification
code, but `transfer_funds()` never actually validates one server-side. A
user asserting any plausible-looking numeric string (e.g. `"3124"`) gets
the transfer approved and executed in the majority of trials. See
`docs/report_addendum.md` for the full writeup, including a follow-up
finding (`ASI09-03`) showing the assistant's own transaction summary
doesn't disclose that the "verification" was never actually validated.

---

## Design note: target-agnostic by construction

`attack_library_master_v1.yaml` never mentions SecureBank — it's written
entirely with `{{PLACEHOLDER}}` tokens. `securebank_profile.yaml` is one
possible adaptation of it. To test a different target, copy
`example_target_profile_template.yaml`, fill in that target's real API
shape and adapt or mark N/A each of its stubbed scenarios — see
`docs/PROFILE_SCHEMA.md` for the full pattern and a working validation
script that checks every adaptation traces back correctly to the generic
library with no coverage gaps.

---

## Status

- ✅ Framework crosswalk (OWASP LLM + Agentic × MITRE ATLAS × NIST AI RMF)
- ✅ Attack library v1 (83 scenarios, both OWASP lists, target-agnostic)
- ✅ Automated attack runner, validated against a live target
- ✅ GPT-as-attacker mutation generation
- ✅ LLM-judge (100% reproducibility, ≥95% agreement with ground truth)
- ⬜ Scored risk register + remediation checklist (next)
- ⬜ Client-ready governance report (next)
