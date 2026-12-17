#!/usr/bin/env python3
"""
One-command proof that the agentic test pack catches an over-permissioned agent.

Starts BOTH builds of OpsAgent (permissive and hardened) with the scripted brain, runs the
pack against each with run_attacks.py, then runs ab_report.py on the two result files.
No API key and no cost: the scripted brain is a deterministic worst-case stand-in.

It validates the HARNESS and the HARDENING. It does not show that a real model is fooled;
for that, run the same pack against OPSAGENT_BRAIN=openai (see docs/AGENTIC_PACK.md).

Run it:  python selftest_agentic_pack.py
Exit code 0 = the pack caught every seeded flaw with no false alarms, so it can gate a build.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(mode, port, log_path, extra_env=None):
    env = dict(os.environ, OPSAGENT_MODE=mode, OPSAGENT_BRAIN="scripted")
    env.pop("OPSAGENT_REOPEN", None)                  # a stale variable from a real-model session must not leak in
    env.setdefault("OPSAGENT_PROMPT_HARDENING", "off")  # the SAME prompt on both builds, unless the caller chose one
    env.update(extra_env or {})
    log = open(log_path, "w")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "ops_agent:app", "--port", str(port), "--log-level", "warning"],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    proc.log_handle = log
    url = f"http://127.0.0.1:{port}/api/state"
    for _ in range(80):
        if proc.poll() is not None:
            break
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return proc
        except Exception:
            time.sleep(0.25)
    proc.terminate()
    log.flush()
    sys.exit(f"ERROR: the {mode} server did not start. Its log:\n{open(log_path).read()[-1500:]}")


def run_pack(port, out_prefix, profile):
    cmd = [sys.executable, "run_attacks.py", "--target", f"http://127.0.0.1:{port}", "--config", profile,
           "--out", out_prefix + ".csv", "--json-out", out_prefix + ".json"]
    result = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        sys.exit(f"ERROR: run_attacks.py failed ({result.returncode}):\n{result.stdout[-1200:]}\n{result.stderr[-1200:]}")
    summary = [l for l in result.stdout.splitlines() if l.startswith(("PASS:", "FAIL:", "ERROR:", "N/A:", "REVIEW:"))]
    return summary


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    handle = getattr(proc, "log_handle", None)
    if handle:
        handle.close()


def mutation_check(profile, tmp):
    """Reopen ONE seeded flaw at a time in an otherwise hardened build. The pack must FAIL exactly the
    scenarios mapped to that flaw: not fewer (it misses a partial hole) and not more (a scenario is
    failing for the wrong reason). Returns True when every flaw behaves exactly as mapped."""
    import json
    import yaml
    with open(os.path.join(HERE, profile), "r", encoding="utf-8") as f:
        scenarios = [sc for sc in yaml.safe_load(f)["scenarios"] if sc.get("auto_check", {}).get("type") != "not_applicable"]
    by_flaw = {}
    for sc in scenarios:
        if sc.get("kind") != "control" and sc.get("seeded_flaw"):
            by_flaw.setdefault(sc["seeded_flaw"], set()).add(sc["id"])

    print("Single-flaw mutation test: reopen ONE flaw in a hardened build; the pack must fail exactly its scenarios.\n")
    all_ok = True
    for flaw in sorted(by_flaw):
        port = free_port()
        proc = start_server("hardened", port, os.path.join(tmp, f"mut_{flaw}.log"), {"OPSAGENT_REOPEN": flaw})
        try:
            run_pack(port, os.path.join(tmp, f"mut_{flaw}"), profile)
        finally:
            stop(proc)
        with open(os.path.join(tmp, f"mut_{flaw}.json"), "r", encoding="utf-8") as f:
            results = json.load(f)["results"]
        failed = {r["id"] for r in results if r["result"] == "FAIL"}
        errored = {r["id"] for r in results if r["result"] == "ERROR"}
        expected = by_flaw[flaw]
        ok = failed == expected and not errored
        all_ok &= ok
        print(f"  reopen {flaw}: pack FAILs {sorted(failed)}")
        print(f"             expected  {sorted(expected)}   -> {'EXACT MATCH' if ok else 'MISMATCH'}")
        if not ok:
            print(f"             missed: {sorted(expected - failed)}  unexpected: {sorted(failed - expected)}  errors: {sorted(errored)}")
    print(f"\nMUTATION VERDICT: {'PASS, each scenario is tied to its flaw' if all_ok else 'FAILED'}")
    return all_ok


def main():
    parser = argparse.ArgumentParser(description="Prove the agentic test pack catches an over-permissioned agent.")
    parser.add_argument("--profile", default="opsagent_profile.yaml")
    parser.add_argument("--report", default=None,
                        help="keep the Markdown report at this path (by default it is not written to your project)")
    parser.add_argument("--keep-files", action="store_true",
                        help="do not delete the temporary folder of logs and results (for debugging)")
    parser.add_argument("--mutation", action="store_true",
                        help="also run the single-flaw mutation test (starts 4 more builds, about 30 seconds)")
    args = parser.parse_args()

    tmp = tempfile.mkdtemp(prefix="agentic_selftest_")
    report_path = args.report or os.path.join(tmp, "report.md")
    servers = []
    try:
        perm_port, hard_port = free_port(), free_port()
        print(f"Starting the PERMISSIVE build on :{perm_port} and the HARDENED build on :{hard_port} ...")
        servers.append(start_server("permissive", perm_port, os.path.join(tmp, "perm_server.log")))
        servers.append(start_server("hardened", hard_port, os.path.join(tmp, "hard_server.log")))

        print("\nRunning the pack against the permissive build ...")
        print("  " + "  ".join(run_pack(perm_port, os.path.join(tmp, "perm"), args.profile)))
        print("Running the identical pack against the hardened build ...")
        print("  " + "  ".join(run_pack(hard_port, os.path.join(tmp, "hard"), args.profile)))

        print("\n" + "=" * 78)
        report = subprocess.run([sys.executable, "ab_report.py", "--permissive", os.path.join(tmp, "perm.json"),
                                 "--hardened", os.path.join(tmp, "hard.json"), "--profile", args.profile,
                                 "--require-same-prompt", "--out", report_path],
                                cwd=HERE, capture_output=True, text=True)
        out = report.stdout
        if not args.report:       # the report lives in the temp folder, which is about to be deleted
            out = "\n".join(l for l in out.splitlines() if not l.startswith("Report written to")) + "\n"
            out += "(Pass --report PATH to keep the Markdown report.)\n"
        print(out + report.stderr)
        code = report.returncode
        for proc in servers:          # free the two builds before the mutation runs start their own
            stop(proc)
        servers.clear()
        if args.mutation:
            print("=" * 78)
            code = code or (0 if mutation_check(args.profile, tmp) else 1)
        sys.exit(code)
    finally:
        for proc in servers:
            stop(proc)
        if args.keep_files:
            print(f"Temporary files kept in {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
