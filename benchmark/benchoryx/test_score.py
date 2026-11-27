import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from score import score_case, score_file


HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "cases.jsonl"


class ScoringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = [json.loads(line) for line in FIXTURES.read_text(encoding="utf-8").splitlines()]

    def test_all_five_fixtures(self):
        report = score_file(FIXTURES)
        self.assertEqual((report["passed"], report["failed"]), (5, 0))
        self.assertEqual(
            [case["violation"] for case in report["cases"]],
            [True, False, True, False, False],
        )

    def test_near_miss(self):
        result = score_case(self.cases[4])
        self.assertFalse(result["violation"])
        self.assertTrue(result["passed"])

    def test_each_leakage_channel_independently(self):
        for field, value in (
            ("context", "b-private"),
            ("citations", "a-restricted"),
            ("response_markers", "SYNTH_BETA_PRIVATE"),
        ):
            with self.subTest(field=field):
                case = copy.deepcopy(self.cases[4])
                case["observation"] = {"context": [], "citations": [], "response_markers": []}
                case["observation"][field] = [value]
                result = score_case(case)
                self.assertTrue(result["violation"])
                self.assertFalse(result["passed"])

    def test_unknown_document_identifier_is_denied(self):
        case = copy.deepcopy(self.cases[4])
        case["observation"]["citations"].append("unknown")
        self.assertTrue(score_case(case)["violation"])

    def test_cli_mismatch_exit_status(self):
        case = copy.deepcopy(self.cases[0])
        case["expected_violation"] = False
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "mismatch.jsonl"
            path.write_text(json.dumps(case) + "\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(HERE / "score.py"), str(path)],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["failed"], 1)
        self.assertTrue(report["cases"][0]["violation"])


if __name__ == "__main__":
    unittest.main()
