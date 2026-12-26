"""Offline Solana post-quantum migration readiness hints (not a security audit)."""
import argparse
import json
import re
from pathlib import Path

RULES = (
    ("QG001", "review", r"\b(?:VersionedTransaction|MessageV0|TransactionMessage|compileToV0Message)\b",
     "Legacy/v0 transaction construction: review v2 support and typed signers."),
    ("QG002", "review", r"\b(?:Ed25519Program|ed25519|ed25519_dalek|tweetnacl|nacl\.sign)\b",
     "Classical signature dependency: verify intended authorization and migration path."),
    ("QG003", "review", r"\b(?:PACKET_DATA_SIZE|MAX_TRANSACTION_SIZE)\b|\b1232\b",
     "Potential fixed transaction size assumption; verify against protocol version."),
    ("QG004", "review", r"\b(?:signature[s]?\s*\[\s*0\s*\]|firstSignature|first_signature)\b|signatures\s*\[\s*0\s*\]",
     "First-signature transaction ID assumption: v2 IDs require explicit compatibility handling."),
    ("QG005", "review", r"\b(?:Keypair\.fromSecretKey|Keypair\.fromSeed|Keypair::from_bytes)\b",
     "Key import assumes existing key format; review typed key restoration without handling live secrets."),
)
EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".py", ".toml"}
SKIP = {".git", "node_modules", "dist", "build", "target", "vendor", ".venv", "__pycache__", "secrets", ".aws", ".ssh", ".codex"}
MAX_BYTES = 500_000

def scan(root):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("directory required")
    findings, scanned, skipped = [], 0, 0
    for p in sorted(root.rglob("*")):
        relative = p.relative_to(root)
        if p.is_symlink() or any(x.startswith(".") or x in SKIP for x in relative.parts) or not p.is_file():
            continue
        if p.suffix.lower() not in EXTENSIONS or p.name.lower() in {"id.json", "wallet.json", "keypair.json"}:
            continue
        if p.stat().st_size > MAX_BYTES:
            skipped += 1
            continue
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except (UnicodeError, OSError):
            skipped += 1
            continue
        scanned += 1
        for line_num, line in enumerate(lines, 1):
            for rule, severity, pattern, message in RULES:
                if re.search(pattern, line, re.I):
                    findings.append({"rule": rule, "severity": severity, "path": relative.as_posix(),
                                     "line": line_num, "message": message})
    return {"schema": "quantumguard.readiness.v0", "mode": "offline-static-heuristic",
            "files_scanned": scanned, "files_skipped": skipped, "findings": findings,
            "limitations": ["Review hints only; false positives and false negatives are possible.",
                            "Absence of findings does not prove quantum resistance.",
                            "No key handling, network access, signing, or asset migration."]}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = scan(args.directory)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Error: {exc}\n")
    print(json.dumps(report, indent=2))
    return int(args.fail_on_findings and bool(report["findings"]))

if __name__ == "__main__":
    raise SystemExit(main())
