"""Turn measured SDK receipts and optional local source hints into migration gates.

Offline, deterministic, no network/keys/signing. Evidence is not a security audit.
A report proves neither authenticity of supplied receipts nor blockchain readiness.
"""
import argparse
import base64
import json
from pathlib import Path
from pq_compat import canonical, digest, fixtures
from quantumguard import scan

POSITIVE = ("v1-ed25519", "v2-ed25519", "v2-ml-dsa-44", "v2-mixed")
NEGATIVE = ("unknown-scheme", "truncated-pq", "trailing-byte", "unsupported-version")
PINS = {"stable": "8.7.0", "experimental": "8.7.0-experimental-20261222145545"}
GO_PIN = "4f34c4daa22a71a1a7976431342e0d5b1f2706b1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    data = path.read_bytes()
    require(len(data) <= 1_000_000, "input too large")
    value = json.loads(data)
    require(isinstance(value, dict), "expected JSON object")
    return value, digest(data)


def check_receipt(report, js=False):
    expected = report.get("receipt_sha256")
    body = {k: v for k, v in report.items() if k != "receipt_sha256"}
    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode() if js else canonical(body)
    require(digest(encoded) == expected, "receipt digest mismatch")


def validated_observations(report, labels, js=False):
    vectors = fixtures()
    rows = report.get("observations")
    require(isinstance(rows, list) and len(rows) == len(labels) * len(vectors), "wrong observation count")
    result = {}
    for row in rows:
        require(isinstance(row, dict), "invalid observation")
        label = row.get("sdk") if js else "go-pre-v2"
        name = row.get("id")
        require(label in labels and name in vectors, "unknown SDK or fixture")
        key = (label, name)
        require(key not in result, "duplicate observation")
        vector = vectors[name]
        require(row.get("wire_sha256") == vector["wire_sha256"], "fixture digest mismatch")
        require(row.get("wire_bytes") == len(base64.b64decode(vector["wire_base64"])), "fixture byte count mismatch")
        require(type(row.get("decoded")) is bool, "missing decode result")
        result[key] = row
    return result


def gate(name, status, evidence, action):
    return {"id": name, "status": status, "fixture_ids": list(evidence), "action": action}


def sdk_gates(label, rows):
    def row(name): return rows[label, name]
    def roundtrip(name):
        r = row(name)
        expected = fixtures()[name]["expected"]
        if not (r["decoded"] is True and r.get("exact_roundtrip") is True and r.get("message_bytes") == expected["message_bytes"]):
            return False
        if label == "go-pre-v2":
            return r.get("signature_count") == len(expected["signers"])
        return (r.get("read_bytes") == r["wire_bytes"] and r.get("wire_version") == expected["version"]
                and r.get("signature_slot_lengths") == [s["inline_bytes"] if s["scheme"] else None for s in expected["signers"]])
    v2 = all(roundtrip(n) for n in POSITIVE[1:])
    malformed = all(row(n)["decoded"] is False for n in NEGATIVE)
    if not v2:
        malformed_status = "not-tested-v2"  # rejection of the version is not malformed-v2 validation
    else:
        malformed_status = "observed-pass" if malformed else "blocked"
    size = row("oversize")
    size_status = ("not-tested-v2" if not v2 else "observed-pass" if size.get("within_size_limit") is False
                   and type(size.get("sdk_size_limit")) is int and size["sdk_size_limit"] < size["wire_bytes"] else "blocked")
    signature_flag = row("v2-ml-dsa-44").get("fully_signed_flag")
    return [
        gate("v1-codec", "observed-pass" if roundtrip(POSITIVE[0]) else "blocked", POSITIVE[:1], "Preserve the exact v1 wire round trip."),
        gate("v2-typed-codec", "observed-pass" if v2 else "blocked", POSITIVE[1:], "Use a v2-aware codec; test typed Ed25519, ML-DSA-44 and mixed signer envelopes."),
        gate("malformed-rejection", malformed_status, NEGATIVE, "Reject unknown schemes, truncation, trailing bytes and unsupported versions explicitly."),
        gate("size-guard", size_status, ("oversize",), "Call a version-specific size guard separately from decode before any future submission."),
        gate("signature-authentication", "unverified", ("v2-ml-dsa-44",),
             "Do not treat populated slots as valid signatures." + (" Dummy input returned fully_signed_flag=true." if signature_flag is True else "")),
        gate("network-interoperability", "unverified", (), "Establish independently verified test-network evidence before any production claim."),
    ]


def build_report(evidence_dir, project=None):
    js, js_hash = read_json(evidence_dir / "js-sdk-report.json")
    go, go_hash = read_json(evidence_dir / "sdk-report.json")
    lock, lock_hash = read_json(evidence_dir / "package-lock.json")
    require(js.get("schema") == "quantumguard.js-sdk-observations.v1" and go.get("schema") == "quantumguard.sdk-observations.v1", "wrong schema")
    check_receipt(js, js=True)
    check_receipt(go)
    require(js.get("lock_sha256") == lock_hash, "lock digest mismatch")
    packages = js.get("packages", [])
    require(len(packages) == 2 and {p["label"]: p["version"] for p in packages} == PINS, "wrong JS SDK pins")
    for p in packages:
        key = "node_modules/@solana/transactions" if p["label"] == "experimental" else "node_modules/stable-transactions"
        item = lock["packages"][key]
        require(item["version"] == p["version"] and item["integrity"] == p["integrity"], "lock entry mismatch")
    require(go.get("sdk_commit") == GO_PIN, "wrong Go SDK pin")
    rows = validated_observations(js, PINS, js=True)
    rows.update(validated_observations(go, ("go-pre-v2",)))
    results = [{"sdk": label, "version": PINS.get(label, GO_PIN), "gates": sdk_gates(label, rows)}
               for label in ("stable", "experimental", "go-pre-v2")]
    report = {"schema": "quantumguard.migration-report.v1", "scope": "offline measured references; not application or security certification",
              "evidence_sha256": {"js-sdk-report.json": js_hash, "sdk-report.json": go_hash, "package-lock.json": lock_hash},
              "sdk_profiles": results,
              "application_review": {"status": "not-scanned", "action": "Run with --project to attach local review hints."},
              "limitations": ["Observed-pass means fixture-specific evidence only, not broad SDK support.", "Receipts are content-bound, not independently signed.", "Dummy signatures are invalid; never submit them.", "No real network execution, signature validation, custody or mainnet readiness is established."]}
    if project is not None:
        source = scan(project)
        mapping = {"QG001": "v2-typed-codec", "QG002": "signature-authentication", "QG003": "size-guard", "QG004": "transaction-id-migration", "QG005": "key-restoration-migration"}
        report["application_review"] = {"status": "review-required" if source["findings"] else "no-patterns-observed", "files_scanned": source["files_scanned"], "files_skipped": source["files_skipped"], "hints": [{**f, "gate": mapping[f["rule"]]} for f in source["findings"]], "limitations": source["limitations"]}
    report["report_sha256"] = digest(canonical(report))
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence-dir", type=Path, default=Path(__file__).resolve().parent)
    p.add_argument("--project", type=Path, help="optional local project to inspect; paths only, no source text")
    a = p.parse_args(argv)
    try:
        print(json.dumps(build_report(a.evidence_dir, a.project), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as e:
        p.exit(2, "Invalid evidence: " + str(e) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
