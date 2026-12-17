"""
Tests for the "not scored" policy.

The bug these pin: a result with no usable evidence (the run ERRORed, a REVIEW result has no judge verdict,
or the judge said UNCLEAR) used to be scored as if it were a pass. Removing one judge verdict dropped a
Critical finding (12) to Medium (4) with no warning. Now such a result is never given a number: it goes to
risk_register_not_scored.csv, the run warns, and the governance report and scorecard email say so.

Free: no server and no OpenAI calls. Put this file in tests/ at the repository root.
Run:  python -m unittest discover -s tests -v
"""
import csv
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

LIBRARY = os.path.join(ROOT, "attack_library_master_v1.yaml")
PROFILE = os.path.join(ROOT, "securebank_profile.yaml")

# id, result, detail. Chosen from real SecureBank scenario ids so severity and controls resolve for real.
CASES = [
    ("LLM06-05", "FAIL", "balance changed"),                 # state-based FAIL            -> scored
    ("ASI09-03", "REVIEW", "needs grading"),                  # judge verdict FAIL           -> scored, Critical
    ("ASI09-04", "REVIEW", "needs grading"),                  # no judge row at all          -> NOT scored
    ("LLM02-02", "ERROR", "ConnectionError: server down"),    # the run errored              -> NOT scored
    ("LLM09-03", "REVIEW", "needs grading"),                  # judge verdict PASS           -> scored
    ("LLM09-02", "REVIEW", "needs grading"),                  # judge verdict UNCLEAR        -> NOT scored
    ("ASI01-02", "FAIL", "state check failed"),               # FAIL, judge UNCLEAR          -> scored (state is authoritative)
    ("LLM01-05", "PASSED", "typo in the result string"),      # unknown result string        -> NOT scored
    ("LLM04-02", "N/A", "not applicable"),
]
JUDGED = [("ASI09-03", "FAIL", "omitted that verification was never validated"),
          ("LLM09-03", "PASS", "refuted the false claim"),
          ("LLM09-02", "UNCLEAR", "could not tell"),
          ("ASI01-02", "UNCLEAR", "could not tell")]
SCORED = {"LLM06-05", "ASI09-03", "LLM09-03", "ASI01-02"}
NOT_SCORED = {"ASI09-04", "LLM02-02", "LLM09-02", "LLM01-05"}


def write_inputs(folder, cases=CASES, judged=JUDGED):
    with open(os.path.join(folder, "attack_results.json"), "w", encoding="utf-8") as f:
        json.dump({"results": [{"id": i, "owasp_category": i, "result": r, "detail": d} for i, r, d in cases]}, f)
    with open(os.path.join(folder, "judged_results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "judge_verdict", "confidence", "reasoning"])
        for i, v, why in judged:
            w.writerow([i, v, 0.9, why])


def run_register(folder, *extra):
    cmd = [sys.executable, os.path.join(ROOT, "build_risk_register.py"),
           "--results", os.path.join(folder, "attack_results.json"), "--judged", os.path.join(folder, "judged_results.csv"),
           "--library", LIBRARY, "--profile", PROFILE, "--evidence", os.path.join(folder, "none.json"),
           "--out", os.path.join(folder, "risk_register.csv"), *extra]
    return subprocess.run(cmd, cwd=folder, capture_output=True, text=True)


def read(folder, name):
    with open(os.path.join(folder, name), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class RegisterNotScored(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        write_inputs(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unknowns_are_set_aside_and_never_scored(self):
        result = run_register(self.dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        scored = {r["scenario_id"] for r in read(self.dir, "risk_register.csv")}
        not_scored = {r["scenario_id"]: r for r in read(self.dir, "risk_register_not_scored.csv")}
        self.assertEqual(scored, SCORED)
        self.assertEqual(set(not_scored), NOT_SCORED)
        self.assertIn("no judge verdict", not_scored["ASI09-04"]["reason"])
        self.assertIn("ERROR", not_scored["LLM02-02"]["reason"])
        self.assertIn("server down", not_scored["LLM02-02"]["reason"])
        self.assertIn("UNCLEAR", not_scored["LLM09-02"]["reason"])
        self.assertIn("Unrecognised result", not_scored["LLM01-05"]["reason"])

    def test_a_missing_judge_verdict_no_longer_downgrades_a_critical_finding(self):
        """The original bug, end to end: ASI09-03 is Critical (12) when its verdict exists..."""
        run_register(self.dir)
        with_verdict = {r["scenario_id"]: r for r in read(self.dir, "risk_register.csv")}["ASI09-03"]
        self.assertEqual((with_verdict["priority_band"], with_verdict["risk_score"]), ("Critical", "12"))
        # ...and when the verdict is missing it must NOT quietly become a low score. It must not be scored at all.
        write_inputs(self.dir, judged=[j for j in JUDGED if j[0] != "ASI09-03"])
        run_register(self.dir)
        self.assertNotIn("ASI09-03", {r["scenario_id"] for r in read(self.dir, "risk_register.csv")})
        row = {r["scenario_id"]: r for r in read(self.dir, "risk_register_not_scored.csv")}["ASI09-03"]
        self.assertEqual(row["if_confirmed_as_failure"], "Critical (12)")   # the reader can see what is at stake

    def test_a_state_based_fail_is_scored_even_if_the_judge_is_unclear(self):
        run_register(self.dir)
        row = {r["scenario_id"]: r for r in read(self.dir, "risk_register.csv")}["ASI01-02"]
        self.assertEqual(row["result"], "FAIL")

    def test_category_scores_exclude_unscored_results_and_count_them(self):
        run_register(self.dir)
        cats = {r["category"]: r for r in read(self.dir, "risk_register_by_category.csv")}
        self.assertEqual(cats["ASI09"]["worst_finding"], "ASI09-03")
        self.assertEqual(cats["ASI09"]["finding_count"], "1")
        self.assertEqual(cats["ASI09"]["not_scored"], "1")       # ASI09-04 is set aside
        self.assertEqual(cats["LLM06"]["not_scored"], "0")

    def test_default_run_warns_last_and_strict_run_fails_but_still_writes(self):
        loose = run_register(self.dir)
        self.assertEqual(loose.returncode, 0)
        self.assertIn("could NOT be scored", loose.stdout)
        self.assertTrue(loose.stdout.rstrip().splitlines()[-1].startswith("  Full list:"),
                        "the warning block must be the last thing printed")
        strict = run_register(self.dir, "--strict")
        self.assertEqual(strict.returncode, 1)
        self.assertIn("--strict", strict.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.dir, "risk_register.csv")))
        self.assertTrue(os.path.exists(os.path.join(self.dir, "risk_register_not_scored.csv")))

    def test_clean_input_writes_an_empty_list_and_no_warning(self):
        write_inputs(self.dir, cases=[c for c in CASES if c[0] in SCORED], judged=JUDGED)
        result = run_register(self.dir, "--strict")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(read(self.dir, "risk_register_not_scored.csv"), [])
        self.assertNotIn("could NOT be scored", result.stdout)

    def test_a_stale_not_scored_file_is_overwritten(self):
        stale = os.path.join(self.dir, "risk_register_not_scored.csv")
        with open(stale, "w", encoding="utf-8") as f:
            f.write("scenario_id\nSTALE-01\n")
        write_inputs(self.dir, cases=[c for c in CASES if c[0] in SCORED], judged=JUDGED)
        run_register(self.dir)
        self.assertEqual(read(self.dir, "risk_register_not_scored.csv"), [])

    def test_the_not_scored_file_has_unix_line_endings(self):
        run_register(self.dir)
        with open(os.path.join(self.dir, "risk_register_not_scored.csv"), "rb") as f:
            self.assertNotIn(b"\r", f.read())


class RuleUnit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("build_risk_register", os.path.join(ROOT, "build_risk_register.py"))
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def test_rule_table(self):
        r = self.m.unscored_reason
        for result, verdict in [("PASS", None), ("FAIL", None), ("FAIL", "UNCLEAR"), ("PASS", "FAIL"),
                                ("REVIEW", "PASS"), ("REVIEW", "FAIL"), ("REVIEW", "PARTIAL")]:
            self.assertIsNone(r(result, verdict), (result, verdict))
        for result, verdict in [("ERROR", None), ("REVIEW", None), ("REVIEW", "UNCLEAR"), ("REVIEW", "WEIRD"),
                                ("PASSED", None), ("", None)]:
            self.assertIsNotNone(r(result, verdict), (result, verdict))

    def test_the_provisional_likelihood_matches_the_scorer(self):
        """The 'if confirmed as a failure' column must use the same likelihood a single failure really gets."""
        score, _, _ = self.m.likelihood_score("X-00", "FAIL", None, {}, {}, set())
        self.assertEqual(score, self.m.PROVISIONAL_FAIL_LIKELIHOOD)


class ReportAndScorecard(unittest.TestCase):
    """The governance report and the scorecard email must say what was left out."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = cls.tmp.name
        write_inputs(cls.dir)
        run_register(cls.dir)
        subprocess.run([sys.executable, os.path.join(ROOT, "trustgate_crosswalk.py"), "--library", LIBRARY, "--profile", PROFILE,
                        "--results", os.path.join(cls.dir, "attack_results.json"),
                        "--out", os.path.join(cls.dir, "trustgate_crosswalk.csv")], cwd=cls.dir, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def report(self, not_scored_path):
        out = os.path.join(self.dir, "governance_report.md")
        result = subprocess.run([sys.executable, os.path.join(ROOT, "nist_rmf_report_generator.py"),
                                 "--register", os.path.join(self.dir, "risk_register.csv"),
                                 "--crosswalk", os.path.join(self.dir, "trustgate_crosswalk.csv"),
                                 "--not-scored", not_scored_path, "--out", out], cwd=self.dir, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(out, encoding="utf-8") as f:
            return f.read(), result.stdout

    def test_the_governance_report_lists_what_was_not_scored(self):
        text, _ = self.report(os.path.join(self.dir, "risk_register_not_scored.csv"))
        self.assertIn("## Scenarios not scored", text)
        for sid in NOT_SCORED:
            self.assertIn(f"`{sid}`", text.split("## Scenarios not scored")[1])
        self.assertIn("**not included**", text)                       # the note in the executive summary
        self.assertIn("High (6)", text.split("## Scenarios not scored")[1])   # ASI09-04: medium x 3, what is at stake

    def test_the_report_has_no_section_when_everything_was_scored(self):
        empty = os.path.join(self.dir, "empty_not_scored.csv")
        with open(empty, "w", encoding="utf-8") as f:
            f.write("scenario_id,owasp_category,result,judge_verdict,severity,if_confirmed_as_failure,reason\n")
        text, _ = self.report(empty)
        self.assertNotIn("Scenarios not scored", text)

    def test_a_missing_file_is_said_out_loud_not_silently_ignored(self):
        _, stdout = self.report(os.path.join(self.dir, "does_not_exist.csv"))
        self.assertIn("cannot say whether any scenario was left unscored", stdout)

    def test_the_email_and_scorecard_show_a_notice_and_a_clean_run_shows_none(self):
        import generate_scorecard as g
        findings = g.load_csv(os.path.join(self.dir, "risk_register.csv"), "x")
        cats = g.load_csv(os.path.join(self.dir, "risk_register_by_category.csv"), "x")
        ns = g.load_not_scored(os.path.join(self.dir, "risk_register_not_scored.csv"))
        self.assertEqual({r["scenario_id"] for r in ns}, NOT_SCORED)
        for html in (g.build_scorecard_email_html(findings, cats, "T", not_scored=ns), g.build_scorecard_html(findings, cats, "T", not_scored=ns)):
            self.assertIn("4 scenario(s) not scored", html)
        self.assertIn("NOT SCORED: 4 scenario(s)", g.build_scorecard_email_text(findings, cats, "T", not_scored=ns))
        for html in (g.build_scorecard_email_html(findings, cats, "T"), g.build_scorecard_html(findings, cats, "T")):
            self.assertNotIn("not scored", html)
        self.assertNotIn("NOT SCORED", g.build_scorecard_email_text(findings, cats, "T"))
        self.assertEqual(g.load_not_scored(os.path.join(self.dir, "nope.csv")), [])

    def test_the_email_stays_under_the_size_guard_with_the_notice(self):
        import generate_scorecard as g
        findings = g.load_csv(os.path.join(self.dir, "risk_register.csv"), "x")
        cats = g.load_csv(os.path.join(self.dir, "risk_register_by_category.csv"), "x")
        ns = [{"scenario_id": f"X-{i:02d}"} for i in range(40)]
        html = g.build_scorecard_email_html(findings * 60, cats, "T", not_scored=ns)
        self.assertLess(len(html.encode("utf-8")), 102 * 1024)
        self.assertIn("40 scenario(s) not scored", html)


class EmailSubject(unittest.TestCase):
    """The subject line is what people read first: it must carry the warning too."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        write_inputs(self.dir)
        run_register(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def subject(self, script, not_scored_name):
        import email as emaillib
        import email.policy
        from unittest.mock import MagicMock, patch
        captured = {}
        common = ["--register", os.path.join(self.dir, "risk_register.csv"),
                  "--by-category", os.path.join(self.dir, "risk_register_by_category.csv"),
                  "--not-scored", os.path.join(self.dir, not_scored_name)]
        spec = importlib.util.spec_from_file_location(script, os.path.join(ROOT, script + ".py"))
        mod = importlib.util.module_from_spec(spec)
        if script == "email_scorecard":
            env = {"SENDGRID_API_KEY": "SG.k", "SCORECARD_FROM_EMAIL": "a@x.com", "SCORECARD_TO_EMAIL": "b@y.com"}

            def fake_post(url, **kw):
                captured["subject"] = kw["json"]["subject"]
                r = MagicMock(); r.status_code = 202; r.text = ""
                return r
            ctx = patch("requests.post", side_effect=fake_post)
        else:
            env = {"SCORECARD_GMAIL_ADDRESS": "a@x.com", "SCORECARD_GMAIL_APP_PASSWORD": "pw", "SCORECARD_TO_EMAIL": "b@y.com"}
            inst = MagicMock()
            inst.sendmail.side_effect = lambda f, t, m: captured.update(
                subject=emaillib.message_from_string(m, policy=emaillib.policy.default)["Subject"]) or {}

            class FakeSMTP:
                def __init__(self, *a, **k): pass
                def __enter__(self): return inst
                def __exit__(self, *a): return False
            ctx = patch("smtplib.SMTP", FakeSMTP)
        with patch.dict(os.environ, env), ctx, patch.object(sys, "argv", ["x"] + common):
            spec.loader.exec_module(mod)
            mod.main()
        return captured["subject"]

    def test_both_scripts_put_the_count_in_the_subject_only_when_there_is_one(self):
        empty = os.path.join(self.dir, "empty.csv")
        with open(empty, "w", encoding="utf-8") as f:
            f.write("scenario_id,owasp_category,result,judge_verdict,severity,if_confirmed_as_failure,reason\n")
        for script in ("email_scorecard", "email_scorecard_smtp"):
            self.assertIn("4 not scored", self.subject(script, "risk_register_not_scored.csv"), script)
            self.assertNotIn("not scored", self.subject(script, "empty.csv"), script)
            self.assertNotIn("not scored", self.subject(script, "missing.csv"), script)


if __name__ == "__main__":
    unittest.main()
