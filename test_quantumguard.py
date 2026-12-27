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
    def test_exact_api_case_and_explicit_version(self):
        (self.root / "sample.ts").write_text(
            "const transactionMessage = arbitrary;\n"
            "const lower = versionedtransaction;\n"
            "const v0 = createTransactionMessage({\n  version: 0,\n});\n"
            "const legacy = VersionedMessage::Legacy(msg);\n"
            "const modern = createTransactionMessage({version: 2});\n"
            "type T = VersionedTransaction;\n")
        hits = [h for h in scan(self.root)["findings"] if h["rule"] == "QG001"]
        self.assertEqual([(h["line"], h["signal"]) for h in hits],
                         [(3, "explicit-legacy-or-v0"), (6, "explicit-legacy-or-v0"),
                          (8, "versioned-api-reference")])
    def test_pda_only_is_not_a_signing_dependency(self):
        (self.root / "pda.rs").write_text("use const_crypto::ed25519;\nconst PDA = ed25519::derive_program_address(foo);\n")
        self.assertEqual(scan(self.root)["findings"], [])
        (self.root / "sign.rs").write_text("use const_crypto::ed25519;\nlet sig = ed25519::verify(foo);\n")
        hits = [h for h in scan(self.root)["findings"] if h["rule"] == "QG002"]
        self.assertEqual([(h["path"], h["line"]) for h in hits], [("sign.rs", 1), ("sign.rs", 2)])
        self.assertEqual(hits[0]["signal"], "dependency-reference")
    def test_context_and_comments(self):
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test.ts").write_text("// VersionedTransaction\ncompileToV0Message();\n")
        (self.root / "app.ts").write_text("VersionedMessage::Legacy(foo)\n")
        hits = scan(self.root)["findings"]
        self.assertEqual([(h["path_context"], h["line"]) for h in hits], [("other-path", 1), ("test-path", 2)])
    def test_cli(self):
        (self.root / "tx.ts").write_text("tx.signatures[0]")
        r = subprocess.run([sys.executable, str(Path(__file__).with_name("quantumguard.py")), str(self.root), "--fail-on-findings"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["findings"][0]["rule"], "QG004")

if __name__ == "__main__":
    unittest.main()
