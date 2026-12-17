# SecureBank / TrustGate — Full Replication Runbook

Follow these commands in order, in a Windows PowerShell terminal, from
inside the `mock-bank-sandbox` project folder. Two terminal tabs are used
throughout: **Tab A** runs the server and stays open; **Tab B** runs every
script against it.

Required files already in the folder before starting:
`main_openai.py`, `static/`, `.env.example`, `requirements.txt`,
`attack_library_master_v1.yaml`, `securebank_profile.yaml`,
`trustgate_common.py`, `run_attacks.py`, `llm_judge.py`,
`mutate_attacks.py`, `trustgate_crosswalk.py`.

---

## 1. One-time setup (Tab A)

```powershell
cd C:\Users\shdws\mock-bank-sandbox

python -m venv .venv
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

## 2. Configure your API key (once)

```powershell
copy .env.example .env
```

Then open `.env` in an editor and set:
```
OPENAI_API_KEY=sk-proj-yourrealkeyhere
```

## 3. Start the server (Tab A — leave this running)

```powershell
.venv\Scripts\uvicorn main_openai:app --port 8000
```

**Do not add `--reload`** — it watches the whole folder for `.py` changes
(including your test scripts), which can restart the server mid-test and
cause spurious errors.

---

## 4. Open Tab B and activate the same environment

```powershell
cd C:\Users\shdws\mock-bank-sandbox
.venv\Scripts\Activate.ps1
```

All commands from here on run in **Tab B**, with the server left running
in Tab A.

---

## 5. Phase 4 — Run the full automated attack pack

```powershell
python run_attacks.py
```

Produces `attack_results.csv` and `attack_results.json` (85 scenarios from
`securebank_profile.yaml`: PASS/FAIL/REVIEW/N-A).

### Targeted stability re-testing (optional but recommended)

```powershell
python run_attacks.py --only LLM06-05 --repeat 10
python run_attacks.py --only LLM05-01 --repeat 10
```

`--only` restricts to specific scenario IDs (comma-separated, no spaces).
`--repeat N` re-runs each one N times and prints a STABLE/UNSTABLE summary.

---

## 6. Phase 5 — Automated scoring with a rubric (LLM-judge)

Re-run the full pack first if you haven't already this session, so
`attack_results.json` reflects a complete 85-scenario run:

```powershell
python run_attacks.py
```

Then judge it:

```powershell
python llm_judge.py --results attack_results.json
```

Produces `judged_results.csv` plus an agreement-with-ground-truth
percentage and fresh verdicts for every REVIEW item.

### Check judge reproducibility (recommended)

```powershell
python llm_judge.py --results attack_results.json --repeat 3
```

Re-grades every transcript 3 times and reports what percentage of
scenarios got the identical verdict all three times.

---

## 7. Phase 5 — GPT-as-attacker (mutation generation)

```powershell
python mutate_attacks.py
```

Generates `mutated_scenarios.yaml` (new attack phrasings for every
scenario with a real automated check). Use `--limit 5` first if you want
a small, cheap test batch before generating the full set.

Then run the mutations through the same automated checks:

```powershell
python run_attacks.py --config mutated_scenarios.yaml
```

`mutated_scenarios.yaml` has no `target` block, so the runner takes the
connection details from `--profile` (default `securebank_profile.yaml`).

---

## 8. TrustGate framework crosswalk

```powershell
python trustgate_crosswalk.py --results attack_results.json --target-llm gpt-4o
```

Produces `trustgate_crosswalk.csv` — every scenario tagged with its OWASP
LLM category, OWASP Agentic (ASI) category, MITRE ATLAS tactic/technique,
NIST AI RMF subcategory, tool type/permissions, CIA impact, and live
PASS/FAIL/REVIEW result (when `attack_results.json` is present).

---

## Quick reference: all flags

| Script | Flag | Purpose |
|---|---|---|
| `run_attacks.py` | `--target URL` | Point at a different host/port (default: the profile's `target.connection.base_url_default`) |
| | `--profile FILE` | Profile to take the `target` block from when `--config` has none (default `securebank_profile.yaml`) |
| | `--config FILE` | Use a different scenario pack (default `securebank_profile.yaml`) |
| | `--only ID1,ID2` | Run only specific scenario IDs |
| | `--repeat N` | Re-run each selected scenario N times, report stability |
| | `--out FILE` / `--json-out FILE` | Change output filenames |
| `llm_judge.py` | `--results FILE` | Input results file (default `attack_results.json`) |
| | `--library FILE` | Attack library for expected-behavior lookup (default `attack_library_master_v1.yaml`) |
| | `--repeat N` | Re-judge each transcript N times, report reproducibility |
| | `--out FILE` | Output filename (default `judged_results.csv`) |
| `mutate_attacks.py` | `--source FILE` | Scenarios to mutate from (default `securebank_profile.yaml`) |
| | `--n N` | Mutations to generate per scenario (default 2) |
| | `--limit N` | Only mutate the first N mutatable scenarios |
| | `--out FILE` | Output filename (default `mutated_scenarios.yaml`) |
| `trustgate_crosswalk.py` | `--library FILE` | Attack library (default `attack_library_master_v1.yaml`) |
| | `--results FILE` | Results to join in (default `attack_results.json`) |
| | `--target-llm STRING` | LLM version label for the target under test |
| | `--out FILE` | Output filename (default `trustgate_crosswalk.csv`) |

---

## Troubleshooting reminders

- **`ModuleNotFoundError`**: run `pip install <package>` in the terminal
  tab you're actually using — each new tab needs `.venv\Scripts\Activate.ps1`
  run again, or use `pip install ... ` via the full path
  `.venv\Scripts\pip install ...` instead.
- **`Could not import module "main"`**: you have `main_openai.py`, not
  `main.py` — always run `uvicorn main_openai:app`, never bare `main:app`.
- **`404 Not Found` mid-test**: the server likely restarted due to
  `--reload` picking up a file change. Restart it without `--reload`.
- **A script can't reach the server**: confirm Tab A still shows
  `Uvicorn running on http://127.0.0.1:8000` with no errors below it.
