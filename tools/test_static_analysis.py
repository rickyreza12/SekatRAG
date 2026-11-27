import json
import unittest
from pathlib import Path
from static_analysis import analyze_python, analyze_c

class FixtureTests(unittest.TestCase):
    def test_cases(self):
        path = Path(__file__).resolve().parents[1] / "fixtures" / "static_cases.json"
        for case in json.loads(path.read_text(encoding="utf-8")):
            with self.subTest(case=case["id"]):
                analyze = analyze_python if case["language"] == "python" else analyze_c
                self.assertEqual([f["rule"] for f in analyze(case["source"])], case["expected"])

    def test_guard_does_not_escape_branch(self):
        self.assertEqual(analyze_python("if is_authorized('a'):\n    delete_user('a')\ndelete_user('b')"), [{"rule": "missing-authorization", "line": 3}])

if __name__ == "__main__":
    unittest.main()
