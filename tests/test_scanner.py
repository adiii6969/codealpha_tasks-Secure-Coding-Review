import unittest
from pathlib import Path

from scanner.analyzer import scan_path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_RULES = {f"PY{number:03d}" for number in range(1, 13)} - {"PY013"}


class ScannerTest(unittest.TestCase):
    def test_vulnerable_app_triggers_expected_rules(self):
        findings = scan_path(ROOT / "target_app" / "vulnerable_app.py")
        found = {f.rule_id for f in findings}
        self.assertTrue(EXPECTED_RULES.issubset(found), EXPECTED_RULES - found)

    def test_vulnerable_app_has_high_severity_findings(self):
        findings = scan_path(ROOT / "target_app" / "vulnerable_app.py")
        self.assertGreaterEqual(sum(1 for f in findings if f.severity == "HIGH"), 5)

    def test_secure_app_is_clean(self):
        self.assertEqual(scan_path(ROOT / "target_app" / "secure_app.py"), [])


if __name__ == "__main__":
    unittest.main()
