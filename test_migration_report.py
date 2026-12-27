import json
from pathlib import Path
import shutil
import tempfile
import unittest
from migration_report import build_report, sdk_gates, validated_observations
from pq_compat import canonical, digest

HERE = Path(__file__).resolve().parent


class MigrationReportTests(unittest.TestCase):
    def test_exact_profiles_and_no_security_claim(self):
        r = build_report(HERE)
        profiles = {p["sdk"]: {g["id"]: g["status"] for g in p["gates"]} for p in r["sdk_profiles"]}
        self.assertEqual(profiles["stable"]["v2-typed-codec"], "blocked")
        self.assertEqual(profiles["go-pre-v2"]["malformed-rejection"], "not-tested-v2")
        self.assertEqual(profiles["experimental"]["v2-typed-codec"], "observed-pass")
        self.assertEqual(profiles["experimental"]["size-guard"], "observed-pass")
        for gates in profiles.values():
            self.assertEqual(gates["signature-authentication"], "unverified")
            self.assertEqual(gates["network-interoperability"], "unverified")
        self.assertEqual(r["report_sha256"], digest(canonical({k: v for k, v in r.items() if k != "report_sha256"})))
        self.assertEqual(r, build_report(HERE))

    def test_fake_receipt_and_rehashed_fixture_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            for name in ("js-sdk-report.json", "sdk-report.json", "package-lock.json"):
                shutil.copyfile(HERE / name, p / name)
            f = p / "js-sdk-report.json"
            obj = json.loads(f.read_text())
            obj["observations"][0]["wire_sha256"] = "0" * 64
            f.write_text(json.dumps(obj))
            with self.assertRaisesRegex(ValueError, "receipt digest mismatch"):
                build_report(p)
            obj.pop("receipt_sha256")
            obj["receipt_sha256"] = digest(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode())
            f.write_text(json.dumps(obj))
            with self.assertRaisesRegex(ValueError, "fixture digest mismatch"):
                build_report(p)

    def test_duplicate_and_regression(self):
        r = json.loads((HERE / "js-sdk-report.json").read_text())
        rows = validated_observations(r, ("stable", "experimental"), js=True)
        rows["experimental", "v2-ml-dsa-44"]["exact_roundtrip"] = False
        gates = {g["id"]: g["status"] for g in sdk_gates("experimental", rows)}
        self.assertEqual(gates["v2-typed-codec"], "blocked")
        self.assertEqual(gates["malformed-rejection"], "not-tested-v2")
        r["observations"][1] = r["observations"][0]
        with self.assertRaisesRegex(ValueError, "duplicate observation"):
            validated_observations(r, ("stable", "experimental"), js=True)

    def test_project_hints_are_not_certification(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "app.ts").write_text("const max=1232; // local test\nconst tx=VersionedTransaction;\n")
            r = build_report(HERE, p)["application_review"]
            self.assertEqual(r["status"], "review-required")
            self.assertEqual({x["gate"] for x in r["hints"]}, {"size-guard", "v2-typed-codec"})
            self.assertTrue(all("source" not in x for x in r["hints"]))


if __name__ == "__main__":
    unittest.main()
