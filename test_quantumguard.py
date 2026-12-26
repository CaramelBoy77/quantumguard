import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from quantumguard import scan

class ReadinessTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()
    def test_rules(self):
        (self.root / "example.ts").write_text("const v = new VersionedTransaction(a);\nEd25519Program\nconst max = 1232;\nconst id = tx.signatures[0];\nKeypair.fromSecretKey(PLACEHOLDER_SENSITIVE_TEST_9F3);\n")
        report = scan(self.root)
        self.assertEqual({f["rule"] for f in report["findings"]}, {"QG001","QG002","QG003","QG004","QG005"})
        self.assertNotIn("PLACEHOLDER_SENSITIVE_TEST_9F3", json.dumps(report))
    def test_hidden_and_dependency_skips(self):
        (self.root / "node_modules").mkdir()
        (self.root / "node_modules" / "a.ts").write_text("Ed25519Program")
        (self.root / ".private.ts").write_text("Ed25519Program")
        (self.root / "wallet.json").write_text("[0,1,2]")
        self.assertEqual(scan(self.root)["files_scanned"], 0)
    def test_clean_report_is_not_security_certification(self):
        (self.root / "app.ts").write_text("console.log('hello')")
        report = scan(self.root)
        self.assertEqual(report["findings"], [])
        self.assertIn("Absence of findings does not prove quantum resistance.", report["limitations"])
    def test_oversize(self):
        (self.root / "huge.ts").write_text("x" * 500001)
        self.assertEqual(scan(self.root)["files_skipped"], 1)
    def test_cli(self):
        (self.root / "tx.ts").write_text("tx.signatures[0]")
        r = subprocess.run([sys.executable, str(Path(__file__).with_name("quantumguard.py")), str(self.root), "--fail-on-findings"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["findings"][0]["rule"], "QG004")

if __name__ == "__main__":
    unittest.main()
