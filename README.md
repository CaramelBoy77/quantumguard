# QuantumGuard — Solana PQ migration readiness
Experimental v0.1, **offline static checker**, not a wallet or security audit. It flags migration-sensitive source patterns: v0 transaction builders, Ed25519-specific paths, packet size assumptions, transaction IDs derived from the first signature, and existing key import formats. Every finding is a review hint, not proof of a vulnerability.

## Run
Python 3.10+; no dependencies and no network calls for the static checker:
```sh
python quantumguard.py path/to/project
python quantumguard.py path/to/project --fail-on-findings
python -m unittest -v
```
JSON output includes source paths, line numbers and explanations, but never source text or keys.

Reference: [Solana post-quantum transaction signing](https://solana.com/upgrades/post-quantum-transaction-signing) (SIMD-0759; schedule subject to change) and [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

## Next verification milestones
- Validate rules against public SDKs; classify false positives and supported versions.
- Design test-only transaction fixtures for edgenet; verify positive and negative outcomes without real funds.
- Publish a compatibility matrix with evidence for each finding and a local-only CI integration.
- Interview potential customers before monetization. Potential model: free CLI with paid CI dashboards and support.
- Threat-model and independent review before making any security guarantee or mainnet tool.
No token, sale, wallet, payment, custody, investment return, or fundraising is implemented. Product demand and commercial viability are unproven.

## Compatibility receipts (experimental)
`pq_compat.py` exports nine deterministic synthetic fixtures for SIMD-0385/0759
wire shapes, with version byte, signature layout, malformed/truncated/oversize
cases and SHA-256 identifiers. They contain deliberately invalid dummy
signatures, not real keys, and **must never be submitted to a blockchain**.

```sh
python pq_compat.py vectors > vectors.json
python pq_compat.py selftest
python pq_compat.py receipt adapter-results.json
python -m unittest -v
```

An adapter under test should parse each `wire_base64`, then emit a JSON object
whose keys are fixture IDs and values match the documented `expected` shape or
error. `receipt` checks exact matches, rejects missing/extra vector IDs and
produces a deterministic SHA-256-bound report. It does not execute the adapter
or independently certify its responses. The self-test only verifies our own
reference shape parser. Configuration masks other than zero are not covered;
this is not full Solana transaction sanitization, RPC interoperability,
cryptographic verification, or mainnet evidence.

## Independent SDK probe: first measured result

The [SDK adapter](sdk_probe.py) invokes the real Solana Foundation Go SDK at
[pinned commit 4f34c4d](https://github.com/solana-foundation/solana-go/tree/4f34c4daa22a71a1a7976431342e0d5b1f2706b1),
using Go 1.26.0. It is not a second implementation of our reference parser.
The [measured JSON receipt](sdk-report.json) records the exact fixture hashes,
actual decode results and round-trip behavior for all nine vectors.

| Test | Actual result |
|---|---|
| v1 Ed25519 synthetic vector | Decoded, 110-byte message, exact 174-byte round trip |
| Seven v2 vectors | Rejected at discriminator 0x82 |
| Unsupported 0x83 vector | Rejected at discriminator 0x83 |

This pre-v2 SDK does not yet test typed signature internals. Rejection is a migration
finding, not a vulnerability. A read-only check of the public Edgenet RPC found
Agave 5.0.0-alpha.2 healthy; four sampled confirmed blocks were empty, so no v2
network transaction was verified. No synthetic signatures were submitted.

Reproduce the offline SDK observations after reviewing the dependency:
```sh
git clone https://github.com/solana-foundation/solana-go.git
git -C solana-go checkout 4f34c4daa22a71a1a7976431342e0d5b1f2706b1
python sdk_probe.py --sdk-dir solana-go --go go > sdk-observations.json
```
Build dependencies may be downloaded. Use `--offline` after caching them.
Next: compare a v2-aware independent implementation and public Edgenet data;
then add an auditable CI integration and developer migration report.

## Developer migration report

Run the measured evidence through explicit migration gates:

```sh
python -B migration_report.py
python -B migration_report.py --project path/to/your/project > local-review.json
python -B -m unittest -v
```

The published [migration report](migration-report.json) is deterministic and
binds the SDK receipts to the exact fixture hashes and dependency lock. It
separates v1/v2 codec results, malformed-envelope rejection, and the explicit
size guard from signature authentication and network interoperability. Stable
Kit and the pinned pre-v2 Go codec block the tested v2 envelopes; experimental
Kit decodes and exactly re-encodes the tested typed envelopes. The deliberately
invalid ML-DSA-44 dummy slot can still return `fully_signed_flag=true`, and an
oversize envelope can decode even when the size guard rejects it. Neither is
proof of validity. Do not send these vectors to a network.

With `--project`, only local static-review paths, line numbers and gate hints
are emitted. No application is certified; even a clean scan may miss issues.
The report and its tests are reproducible locally and in CI.

## Independent Qavvi interoperability evidence

[Eleven reproducible checks](QAVVI.md) exercise a pinned public Qavvi readiness
action against published, expired or synthetic fixtures. The measured
[receipt](qavvi-report.json) separates envelope decoding, cryptographic
authentication, size headroom and public replay evidence. No network
submission, wallet access or endorsement is involved.

## Static scanner benchmark

The [measured scanner review](scanner-review.json) evaluates the pinned MIT
[Solana program-examples corpus](https://github.com/solana-developers/program-examples/tree/dbda10716155e8a00ca2023d8660c32035bf17c4): 869 files, zero skipped.
The revised scanner reports 137 review hints instead of 171: 101 explicit
legacy/v0 calls (including 66 previously missed) and 36 API references, all
in test paths. It removes 96 camelCase variable matches and four PDA-only
derivation hints. These are corpus-specific observations, not vulnerability
counts or an accuracy claim. The JSON includes reproducibility instructions
and limitations.

A clean checkout with Git automatic CRLF conversion previously broke evidence
file hashes on Windows. The repository now pins LF for text files; a fresh
Windows checkout of the tested change passed all 19 unit tests and reproduced
the migration report after normalizing stdout line endings.
