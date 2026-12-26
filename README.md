# QuantumGuard — Solana PQ migration readiness
Experimental v0.1, **offline static checker**, not a wallet or security audit. It flags migration-sensitive source patterns: v0 transaction builders, Ed25519-specific paths, packet size assumptions, transaction IDs derived from the first signature, and existing key import formats. Every finding is a review hint, not proof of a vulnerability.

## Run
Python 3.10+; no dependencies and no network calls:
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
cryptographic verification, or mainnet evidence. Next: test a pinned external
SDK/indexer implementation against the same vectors, document actual differences,
and verify behavior against read-only Edgenet responses.
