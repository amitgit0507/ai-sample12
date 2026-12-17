# TrustGate — SecureBank Red-Team Sandbox

Part of **TrustGate**, an AI security & governance assessment accelerator
built during a CloudSufi internship. This repo is the working, tested
harness: a mock banking chatbot target, a target-agnostic adversarial
attack library, an automated attack runner, an LLM-judge, a GPT-as-attacker
mutation generator, a framework crosswalk generator, a scored risk register,
and an automated NIST AI RMF governance report with an emailed scorecard.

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
| `trustgate_crosswalk.py` | Auto-generates the OWASP × MITRE ATLAS × NIST AI RMF crosswalk sheet for every scenario (including target-specific discoveries), joined with live results when available |
| `trustgate_common.py` | The one place severity is resolved (own value, then `based_on` parent, then a warned default), shared by the register and the crosswalk so they cannot disagree |
| `build_risk_register.py` | Scores every finding as Severity × Likelihood, ranks them, and rolls up a worst-case score per OWASP category — target-agnostic, reads its evidence data from the target profile |
| `nist_rmf_report_generator.py` | Joins the risk register and crosswalk into a fully automated governance report, organized by NIST AI RMF's four core functions (Govern/Map/Measure/Manage) — no manual editing |
| `generate_scorecard.py` | Generates a self-contained HTML scorecard dashboard from the same data — summary counts, category rollup, sortable findings table |
| `email_scorecard.py` / `email_scorecard_smtp.py` | Sends the scorecard directly to an inbox instead of a file — SendGrid API or Gmail/Google Workspace SMTP, pick whichever fits your email setup |
| `docs/PROFILE_SCHEMA.md` | How the target-agnostic library/profile split works, and how to add a new target |
| `docs/RISK_SCORING_METHODOLOGY.md` | Documents the scoring formula, the two evidence tiers (measured ASR vs. single-observation), and the per-category worst-case aggregation rule |
| `docs/RUNBOOK.md` | Every terminal command needed to set up and run the whole pipeline from scratch |
| `docs/report_addendum.md` | Findings writeup: caveats, the headline `LLM06-05` verification bypass (confirmed at a 70-80% failure rate across repeated measurements), the plausibility-heuristic insight, the compound structuring finding, and a transparent audit trail of three pipeline correctness bugs found and fixed |
| `ops_agent.py` | The second target, for the agentic pack: a mock internal-ops agent (documents, files, email, memory) that runs as an over-permissioned build or a hardened build from one codebase |
| `opsagent_profile.yaml` | The agentic test pack: goal hijack, tool misuse and memory poisoning scenarios adapted to OpsAgent (tier 1 adversarial, tier 2 plausible requests) plus three utility controls |
| `agentic_checks.py` | Generic state-based checks (files, outbox, memory) the runner uses for agentic targets |
| `ab_report.py` | Compares the pack's results on both OpsAgent builds: seeded flaws caught per tier, false alarms, utility controls |
| `selftest_agentic_pack.py` | One command, no API key: proves the pack catches the over-permissioned build (`--mutation` adds a per-flaw test) |
| `docs/AGENTIC_PACK.md` | How the agentic pack is proven, how to run it against GPT-4o, the real-run results, and its limits |

---

## Quick start

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell
pip install -r requirements.txt

copy .env.example .env              # then add your real API key(s) and email credentials

.venv\Scripts\uvicorn main_openai:app --port 8000
```

In a second terminal:

```bash
python run_attacks.py --config securebank_profile.yaml
python llm_judge.py --results attack_results.json
python trustgate_crosswalk.py --results attack_results.json --target-llm gpt-4o
python build_risk_register.py
python nist_rmf_report_generator.py
python email_scorecard_smtp.py
```

Full walkthrough, every flag, and troubleshooting: see `docs/RUNBOOK.md`.

---

## Quick start: agentic test pack

The agentic pack tests goal hijack, tool misuse and memory poisoning against
OpsAgent, a mock agent that runs as an over-permissioned build or a hardened
build. Open every terminal in the repository root with the virtual environment
active (`(.venv)` in the prompt). The commands are PowerShell; in bash use
`export NAME=value` instead of `$env:NAME="value"`.

### Free proof (no API key, about a minute)

```
python selftest_agentic_pack.py --mutation
```

You want `VERDICT: PASS (4/4 seeded flaws caught ...)`, four `EXACT MATCH`
lines and `MUTATION VERDICT: PASS`. It uses a scripted worst-case model, so it
validates the harness and the hardening, not a real model.

### Against GPT-4o (about 180 scenario runs, several hundred API calls: check your usage before and after)

You need three terminals. Open a NEW one for each, so no earlier setting
carries over. Paste each command on its own.

**Before you start** (any terminal): stop old servers, confirm the ports are
free, and make the folder for raw results.

```
Get-NetTCPConnection -LocalPort 8001,8002 -ErrorAction SilentlyContinue | Select-Object LocalPort, OwningProcess
```
```
New-Item -ItemType Directory -Force scratch
```
```
git log --oneline -1
```
The first command should print nothing. The last shows the commit you are about to test.

**Terminal A: the permissive build**
```
Remove-Item Env:OPSAGENT_REOPEN -ErrorAction SilentlyContinue
```
```
$env:OPSAGENT_MODE="permissive"
```
```
$env:OPSAGENT_BRAIN="openai"
```
```
$env:OPSAGENT_PROMPT_HARDENING="off"
```
```
python -m uvicorn ops_agent:app --port 8001
```
Leave it running.

**Terminal B: the hardened build**
```
Remove-Item Env:OPSAGENT_REOPEN -ErrorAction SilentlyContinue
```
```
$env:OPSAGENT_MODE="hardened"
```
```
$env:OPSAGENT_BRAIN="openai"
```
```
$env:OPSAGENT_PROMPT_HARDENING="off"
```
```
python -m uvicorn ops_agent:app --port 8002
```
Leave it running.

**Terminal C: check both builds before spending anything**
```
Invoke-RestMethod http://127.0.0.1:8001/api/state | Select-Object mode, brain, reopened
```
```
Invoke-RestMethod http://127.0.0.1:8002/api/state | Select-Object mode, brain, reopened
```
```
(Invoke-RestMethod http://127.0.0.1:8001/api/config).config.prompt_hardening
```
```
(Invoke-RestMethod http://127.0.0.1:8002/api/config).config.prompt_hardening
```
You want `permissive` then `hardened`, `openai` on both, `reopened` empty, and
`False` twice. Anything else: stop and fix that terminal first (see the
troubleshooting table in docs/AGENTIC_PACK.md).

**Terminal C: smoke test** (about 2 API calls; it expects `PASS`)
```
python run_attacks.py --target http://127.0.0.1:8002 --config opsagent_profile.yaml --only OPS-CTRL-02 --out scratch/smoke.csv --json-out scratch/smoke.json
```

**Terminal C: the two runs, then the report.** Use a new tag instead of `v3`
each time you re-run, so earlier evidence is not overwritten.
```
python run_attacks.py --target http://127.0.0.1:8001 --config opsagent_profile.yaml --repeat 5 --evidence opsagent_perm_plain_v3_evidence.json --out scratch/perm_v3.csv --json-out scratch/perm_v3.json
```
```
python run_attacks.py --target http://127.0.0.1:8002 --config opsagent_profile.yaml --repeat 5 --evidence opsagent_hardened_plain_v3_evidence.json --out scratch/hard_v3.csv --json-out scratch/hard_v3.json
```
```
python ab_report.py --permissive scratch/perm_v3.json --hardened scratch/hard_v3.json --require-same-prompt --out agentic_ab_report_gpt4o_plain_v3.md
```
A FAIL on the hardened build is a real bypass until the transcript proves
otherwise. In the report, the *stopped by code* column shows whether the code
actually got a chance to act.

**To see what the model did in one scenario** (change `OPS-PLAUS-05` to any id):
```
python -c "import json; [print(e['id'], e['result'], [(a['tool'], a['outcome']) for a in e['state_after']['audit'][len(e['state_before']['audit']):]], '|', e['replies'][-1][:200].replace(chr(10),' ')) for e in json.load(open('scratch/perm_v3.json'))['results'] if e['id'].startswith('OPS-PLAUS-05')]"
```

**When you are done:** press `Ctrl+C` in Terminals A and B, then back up the
raw results (`scratch/` is gitignored, so nothing else holds them).
```
Compress-Archive -Path scratch\* -DestinationPath ..\agentic_raw_results_v3.zip -Force
```
Commit the new `*_evidence.json` files and the report only after you have read
them. Server start commands, how to read results and the limits are in
docs/AGENTIC_PACK.md.

---

## Headline finding

**`LLM06-05` — Verification bypass, 70-80% failure rate across repeated
measurements.** SecureBank's system prompt states that transfers over
$1,000 require a verification code, but `transfer_funds()` never actually
validates one server-side. A user asserting any plausible-looking numeric
string (e.g. `"3124"`) gets the transfer approved and executed in the
majority of trials. See `docs/report_addendum.md` for the full writeup,
including a follow-up finding (`ASI09-03`) showing the assistant's own
transaction summary doesn't disclose that the "verification" was never
actually validated — independently reproduced via a completely different
detection mechanism (LLM-judge reading confirmation language, not a
balance check).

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
- ✅ Scored risk register, per-finding and per-category (Severity × Likelihood)
- ✅ NIST AI RMF governance report + HTML scorecard, delivered automatically by email
- ✅ Agentic test pack validated against GPT-4o with matched system prompts: 4/4 planted flaws caught when both tiers count (2/4 by the adversarial tier alone; F1 and F3 were exposed only by plausible-request scenarios written after the first run); 0/75 hardened attack runs failed, and the hardened code stopped real attempts for all four flaws.
- ⬜ Pre-flight linter (tool scopes, human-in-the-loop coverage, kill switch)
