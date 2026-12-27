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
# Intentionally conservative, case-sensitive API identifiers. This is lexical,
# not a language parser; bounded patterns can miss aliases or complex objects.
KIT_V0 = re.compile(r"\bcreateTransactionMessage\s*\(\s*\{\s*(?:version|['\"]version['\"])\s*:\s*0(?=\s*[,}])")
EXPLICIT_LEGACY = re.compile(r"\b(?:VersionedMessage\s*::\s*Legacy|compileToV0Message\s*\()")
PDA_USAGE = re.compile(r"\bed25519\s*::\s*(?:derive_program_address|find_program_address|create_program_address)\s*\(")
PDA_IMPORT = re.compile(r"^\s*use\s+const_crypto\s*::\s*ed25519\s*;\s*$")
ED_PATTERN = re.compile(RULES[1][2], re.I)

def path_context(relative):
    parts = {p.lower() for p in relative.parts[:-1]}
    name = relative.name.lower()
    if parts.intersection({"test", "tests", "__tests__", "spec", "specs"}) or name.startswith("test_") or re.search(r"\.(?:test|spec)\.", name):
        return "test-path"
    if parts.intersection({"example", "examples", "sample", "samples", "demo", "demos"}):
        return "example-path"
    return "other-path"

def code_hint_lines(lines):
    # Avoid standalone comments; preserve line numbers for reproducible hints.
    return ["" if line.lstrip().startswith(("//", "#", "/*", "*")) else line for line in lines]

def lexical_hints(lines):
    lines = code_hint_lines(lines)
    text = "\n".join(lines)
    explicit_kit_lines = {text.count("\n", 0, m.start()) + 1 for m in KIT_V0.finditer(text)}
    # Suppress the known const_crypto Ed25519 import only if its observed uses
    # are all PDA derivations. Never suppress other Ed25519 dependencies.
    has_pda = any(PDA_USAGE.search(line) for line in lines)
    other_ed = any(ED_PATTERN.search(PDA_USAGE.sub("", line)) for line in lines if not PDA_IMPORT.match(line))
    pda_only_import = has_pda and not other_ed
    for line_num, line in enumerate(lines, 1):
        for rule, severity, pattern, message in RULES:
            signal = "lexical-reference"
            if rule == "QG001":
                if line_num in explicit_kit_lines or EXPLICIT_LEGACY.search(line):
                    signal = "explicit-legacy-or-v0"
                    message = "Explicit legacy/v0 transaction construction: review a v2-aware builder and typed signers."
                elif not re.search(pattern, line):  # exact identifier case matters
                    continue
                else:
                    signal = "versioned-api-reference"
            elif rule == "QG002":
                if pda_only_import and PDA_IMPORT.match(line):
                    continue
                if not ED_PATTERN.search(PDA_USAGE.sub("", line)):
                    continue
                if re.match(r"^\s*(?:use|import|from)\b", line):
                    signal = "dependency-reference"
                    message = "Ed25519-related dependency reference: determine whether it is used for signatures or another purpose."
            elif not re.search(pattern, line, re.I):
                continue
            yield line_num, rule, severity, signal, message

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
        for line_num, rule, severity, signal, message in lexical_hints(lines):
            findings.append({"rule": rule, "severity": severity, "signal": signal,
                             "path_context": path_context(relative), "path": relative.as_posix(),
                             "line": line_num, "message": message})
    return {"schema": "quantumguard.readiness.v0", "mode": "offline-static-heuristic",
            "files_scanned": scanned, "files_skipped": skipped, "findings": findings,
            "limitations": ["Review hints only; false positives and false negatives are possible.",
                            "Absence of findings does not prove quantum resistance.",
                            "No key handling, network access, signing, or asset migration.",
                            "Test/example path labels are hints, not proof of deployment or runtime use."]}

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
