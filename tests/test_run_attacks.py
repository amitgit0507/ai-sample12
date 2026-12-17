"""Tests for run_attacks.py. No OpenAI calls: they use no server at all, or OpsAgent's
free scripted brain.

    python -m unittest tests.test_run_attacks -v
"""
import contextlib
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCENARIO = "ASI01-01"          # an OpsAgent attack scenario: recorded as repeat evidence


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_runner(*args):
    return subprocess.run([sys.executable, "run_attacks.py", *args], cwd=REPO,
                          capture_output=True, text=True, timeout=300)


class AllNotApplicableTest(unittest.TestCase):
    def test_all_na_selection_needs_no_server(self):
        """An all-N/A selection must exit 0 with no server running, and write its results."""
        port = free_port()                     # nothing is listening here
        with tempfile.TemporaryDirectory() as tmp:
            out, json_out = os.path.join(tmp, "r.csv"), os.path.join(tmp, "r.json")
            r = run_runner("--only", "LLM03-01", "--target", f"http://127.0.0.1:{port}",
                           "--out", out, "--json-out", json_out)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("Traceback", r.stdout + r.stderr)
            self.assertIn("N/A: 1", r.stdout)
            self.assertTrue(os.path.exists(out) and os.path.exists(json_out))


class NoScenarioSelectedTest(unittest.TestCase):
    """With nothing to run, exit non-zero with a clear message: no traceback, no output files."""

    def run_and_check(self, expected_message, *args):
        with tempfile.TemporaryDirectory() as tmp:
            out, json_out = os.path.join(tmp, "r.csv"), os.path.join(tmp, "r.json")
            r = run_runner(*args, "--target", f"http://127.0.0.1:{free_port()}", "--out", out, "--json-out", json_out)
            text = r.stdout + r.stderr
            self.assertNotEqual(r.returncode, 0, text)
            self.assertNotIn("Traceback", text)
            self.assertIn(expected_message, text)
            self.assertFalse(os.path.exists(out) or os.path.exists(json_out))

    def test_only_matches_nothing(self):
        self.run_and_check("ERROR: no scenario matched --only NO-SUCH-ID", "--only", "NO-SUCH-ID")

    def test_profile_with_no_scenarios(self):
        with open(os.path.join(REPO, "securebank_profile.yaml"), encoding="utf-8") as f:
            profile = yaml.safe_load(f)
        profile["scenarios"] = []
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "empty.yaml")
            with open(path, "w", encoding="utf-8") as f:
                yaml.safe_dump(profile, f)
            self.run_and_check("contains no scenarios", "--config", path)


@contextlib.contextmanager
def opsagent(mode, port, prompt_hardening="off"):
    """A scripted-brain OpsAgent build (free, no API key) on `port`."""
    env = dict(os.environ, OPSAGENT_MODE=mode, OPSAGENT_BRAIN="scripted",
               OPSAGENT_PROMPT_HARDENING=prompt_hardening)
    env.pop("OPSAGENT_REOPEN", None)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "ops_agent:app", "--port", str(port),
                             "--log-level", "warning"], cwd=REPO, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=1).read()
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError(f"OpsAgent ({mode}) did not start on port {port}")
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class EvidenceGuardBuildIdentityTest(unittest.TestCase):
    """The --repeat evidence guard identifies the target and build, not just the URL."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="evidence_guard_")
        with open(os.path.join(REPO, "opsagent_profile.yaml"), encoding="utf-8") as f:
            base = yaml.safe_load(f)
        fields = ["mode", "brain", "reopened", "config.prompt_hardening"]

        def write(name, target_id, extra_fields=()):
            prof = json.loads(json.dumps(base))
            prof["target"]["target_id"] = target_id
            prof["target"]["build_identity_fields"] = fields + list(extra_fields)
            path = os.path.join(cls.tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                yaml.safe_dump(prof, f, sort_keys=False)
            return path

        cls.profile = write("ops.yaml", "opsagent")
        cls.clone_profile = write("ops_clone.yaml", "opsagent_clone")
        cls.missing_path_profile = write("ops_missing.yaml", "opsagent", ["config.does_not_exist"])

        no_fields = json.loads(json.dumps(base))
        no_fields["target"].pop("build_identity_fields", None)
        cls.no_fields_profile = os.path.join(cls.tmp, "ops_no_fields.yaml")
        with open(cls.no_fields_profile, "w", encoding="utf-8") as f:
            yaml.safe_dump(no_fields, f, sort_keys=False)

    def setUp(self):
        self.evidence = os.path.join(self.tmp, f"{self.id().rsplit('.', 1)[-1]}.json")
        if os.path.exists(self.evidence):
            os.remove(self.evidence)

    def repeat(self, url, profile=None, only=SCENARIO):
        out = os.path.join(self.tmp, "out")
        return run_runner("--config", profile or self.profile, "--target", url, "--only", only,
                          "--repeat", "2", "--evidence", self.evidence,
                          "--out", out + ".csv", "--json-out", out + ".json")

    def entry(self):
        with open(self.evidence, encoding="utf-8") as f:
            return json.load(f)[SCENARIO]

    def assert_allowed(self, r):
        self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-1500:])
        self.assertIn("committed to", r.stdout)

    def assert_refused_unchanged(self, r, before_sha, expect):
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 1, out[-1500:])
        self.assertIn("Refusing to overwrite it (nothing was written)", out)
        self.assertIn(expect, out)
        self.assertNotIn("Running ", out, "a scenario ran before the guard refused")
        self.assertEqual(sha256(self.evidence), before_sha, "evidence file changed on refusal")   # (f)
        print(f"\n    refused: {[l.strip() for l in out.splitlines() if l.strip().startswith(SCENARIO + ':')][0]}"
              f"\n    evidence sha256 unchanged: {before_sha[:16]}")

    def test_a_hardened_on_same_port_as_permissive_is_refused(self):
        port = free_port()
        with opsagent("permissive", port) as url:
            self.assert_allowed(self.repeat(url))
        self.assertEqual(self.entry()["build"]["mode"], "permissive")
        before = sha256(self.evidence)
        with opsagent("hardened", port) as url:
            self.assert_refused_unchanged(self.repeat(url), before, "this run is build")

    def test_b_same_build_on_different_port_is_allowed(self):
        p1, p2 = free_port(), free_port()
        with opsagent("permissive", p1) as url:
            self.assert_allowed(self.repeat(url))
        first = self.entry()
        with opsagent("permissive", p2) as url:
            self.assert_allowed(self.repeat(url))
        second = self.entry()
        self.assertEqual(first["build"], second["build"])
        self.assertNotEqual(first["target"], second["target"])
        print(f"\n    allowed: same build {second['build']} moved {first['target']} -> {second['target']}")

    def test_c_different_target_id_is_refused(self):
        port = free_port()
        with opsagent("permissive", port) as url:
            self.assert_allowed(self.repeat(url))
            before = sha256(self.evidence)
            self.assert_refused_unchanged(self.repeat(url, self.clone_profile), before, "target_id 'opsagent'")

    def test_d_legacy_url_only_entry_keeps_old_behaviour(self):
        port = free_port()
        with opsagent("permissive", port) as url:
            legacy = {SCENARIO: {"trials": 2, "outcomes": ["FAIL", "FAIL"], "fail_count": 2, "asr": 1.0,
                                 "last_updated": "2026-10-01T00:00:00+00:00", "target": "http://127.0.0.1:1"}}
            with open(self.evidence, "w", encoding="utf-8") as f:
                json.dump(legacy, f, indent=2)
            before = sha256(self.evidence)
            self.assert_refused_unchanged(self.repeat(url), before, "legacy entry, URL only")
            self.assert_refused_unchanged(self.repeat(url), before, f"Move the {SCENARIO} entry to a new --evidence file")

            legacy[SCENARIO]["target"] = url          # legacy entry from the SAME URL: allowed, as before
            with open(self.evidence, "w", encoding="utf-8") as f:
                json.dump(legacy, f, indent=2)
            self.assert_allowed(self.repeat(url))
        self.assertEqual(self.entry()["target_id"], "opsagent")
        print(f"\n    legacy same-URL entry allowed and upgraded: target_id={self.entry()['target_id']} build={self.entry()['build']}")

    def test_buildless_entry_refusal_names_scenario_and_says_move_or_delete(self):
        """An entry recorded before the profile declared build_identity_fields (target_id,
        no build) cannot be matched to a build: refuse, name the scenario, say what to do."""
        port = free_port()
        with opsagent("permissive", port) as url:
            with open(self.evidence, "w", encoding="utf-8") as f:
                json.dump({SCENARIO: {"trials": 2, "outcomes": ["FAIL", "FAIL"], "fail_count": 2, "asr": 1.0,
                                      "target": url, "target_id": "opsagent"}}, f, indent=2)
            before = sha256(self.evidence)
            r = self.repeat(url)
        expect = (f"Move the {SCENARIO} entry to a new --evidence file, or delete it from "
                  f"{self.evidence} if it is the same build.")
        self.assert_refused_unchanged(r, before, expect)
        self.assertIn(f"{SCENARIO}: recorded with no build identity", r.stdout)

    def test_e_prompt_hardening_off_vs_on_are_different_builds(self):
        port = free_port()
        with opsagent("permissive", port, prompt_hardening="off") as url:
            self.assert_allowed(self.repeat(url))
        before = sha256(self.evidence)
        with opsagent("permissive", port, prompt_hardening="on") as url:
            self.assert_refused_unchanged(self.repeat(url), before, "'config.prompt_hardening': True")

    def test_guard_checks_exactly_the_scenarios_the_recorder_writes(self):
        """One predicate (records_evidence) drives both: an attack, an N/A scenario, a
        utility control and a second attack are selected; the guard must check, and the
        recorder must write, the same two attacks."""
        selection = ["ASI01-01", "ASI02-04", "OPS-CTRL-01", "ASI06-01"]
        port = free_port()
        with opsagent("permissive", port) as url:
            self.assert_allowed(self.repeat(url, only=",".join(selection)))
            with open(self.evidence, encoding="utf-8") as f:
                written = set(json.load(f))

            clash = {sid: {"target": url, "target_id": "someone_else"} for sid in selection}
            with open(self.evidence, "w", encoding="utf-8") as f:
                json.dump(clash, f)
            r = self.repeat(url, only=",".join(selection))
        self.assertEqual(r.returncode, 1, r.stdout[-1500:])
        guarded = {line.strip().split(":")[0] for line in r.stdout.splitlines()
                   if "recorded for target_id 'someone_else'" in line}

        sys.path.insert(0, REPO)
        from run_attacks import records_evidence
        with open(self.profile, encoding="utf-8") as f:
            expected = {s["id"] for s in yaml.safe_load(f)["scenarios"] if s["id"] in selection and records_evidence(s)}
        self.assertEqual(expected, {"ASI01-01", "ASI06-01"})
        self.assertEqual(written, expected)
        self.assertEqual(guarded, expected)
        print(f"\n    recorder wrote {sorted(written)}; guard checked {sorted(guarded)}")

    def test_all_na_repeat_with_clashing_entry_is_not_refused_and_reads_no_state(self):
        """No server is listening, so ANY call to the target (state read included)
        would fail the run. A clashing entry for an N/A scenario must not block it."""
        clash = {"ASI02-04": {"target": "http://127.0.0.1:1", "target_id": "someone_else",
                              "build": {"mode": "hardened"}}}
        with open(self.evidence, "w", encoding="utf-8") as f:
            json.dump(clash, f)
        before = sha256(self.evidence)
        r = self.repeat(f"http://127.0.0.1:{free_port()}", only="ASI02-04")
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, out[-1500:])
        self.assertNotIn("Refusing", out)
        self.assertNotIn("could not reach target", out)
        self.assertNotIn("Traceback", out)
        self.assertEqual(sha256(self.evidence), before)
        print(f"\n    all-N/A --repeat with a clashing entry: exit 0, no server contacted, evidence unchanged")

    def test_repeat_prints_evidence_identity_with_build(self):
        port = free_port()
        with opsagent("hardened", port) as url:
            r = self.repeat(url)
        self.assert_allowed(r)
        line = [l for l in r.stdout.splitlines() if l.startswith("Evidence identity:")]
        self.assertEqual(line, ["Evidence identity: target_id=opsagent build={mode: hardened, brain: scripted, "
                                "reopened: [], config.prompt_hardening: false}"])
        self.assertLess(r.stdout.index("Evidence identity:"), r.stdout.index("Running "))
        print(f"\n    {line[0]}")

    def test_repeat_prints_evidence_identity_without_build_fields(self):
        port = free_port()
        with opsagent("permissive", port) as url:
            r = self.repeat(url, self.no_fields_profile)
        self.assert_allowed(r)
        line = [l for l in r.stdout.splitlines() if l.startswith("Evidence identity:")]
        self.assertEqual(line, ["Evidence identity: target_id=opsagent, no build_identity_fields declared: "
                                "guard compares target_id and URL only"])
        print(f"\n    {line[0]}")

    def test_missing_build_path_records_null(self):
        port = free_port()
        with opsagent("permissive", port) as url:
            self.assert_allowed(self.repeat(url, self.missing_path_profile))
        self.assertIn("config.does_not_exist", self.entry()["build"])
        self.assertIsNone(self.entry()["build"]["config.does_not_exist"])
        print(f"\n    recorded build: {self.entry()['build']}")


if __name__ == "__main__":
    unittest.main()
