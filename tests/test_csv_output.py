"""CSV outputs must use "\n" line endings on every OS, so regenerating a committed CSV
on Windows or a Mac does not rewrite the whole file. No OpenAI calls.

    python -m unittest tests.test_csv_output -v
"""
import ast
import glob
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args):
    return subprocess.run([sys.executable, *args], cwd=REPO, capture_output=True, text=True, timeout=300)


class EveryCsvWriterSetsLineterminatorTest(unittest.TestCase):
    def test_every_csv_writer_passes_lineterminator_newline(self):
        """Covers writers that cannot run here without an API key (llm_judge.py)."""
        calls = []
        for path in glob.glob(os.path.join(REPO, "*.py")):
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), path)
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ("writer", "DictWriter")
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "csv"):
                    kw = {k.arg: k.value for k in node.keywords}
                    ok = isinstance(kw.get("lineterminator"), ast.Constant) and kw["lineterminator"].value == "\n"
                    calls.append((os.path.basename(path), node.lineno, ok))
        self.assertTrue(calls, "found no csv writers at all")
        bad = [(f, line) for f, line, ok in calls if not ok]
        self.assertEqual(bad, [], f'csv writers without lineterminator="\\n": {bad}')


class RegeneratedCsvHasNoCarriageReturnTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="csv_lf_")

    def assert_no_cr(self, path):
        with open(path, "rb") as f:
            data = f.read()
        self.assertTrue(data, f"{path} is empty")
        self.assertNotIn(b"\r", data, f"{os.path.basename(path)} contains \\r")

    def test_run_attacks_csv(self):
        out = os.path.join(self.tmp, "results.csv")
        # all-N/A selection: needs no server
        r = run("run_attacks.py", "--only", "LLM03-01,LLM01-03", "--target", "http://127.0.0.1:1",
                "--out", out, "--json-out", os.path.join(self.tmp, "results.json"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_no_cr(out)

    def test_trustgate_crosswalk_csv(self):
        out = os.path.join(self.tmp, "crosswalk.csv")
        r = run("trustgate_crosswalk.py", "--results", "attack_results.json", "--out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_no_cr(out)

    def test_build_risk_register_csvs(self):
        out = os.path.join(self.tmp, "register.csv")
        r = run("build_risk_register.py", "--out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_no_cr(out)
        self.assert_no_cr(os.path.join(self.tmp, "register_by_category.csv"))


if __name__ == "__main__":
    unittest.main()
