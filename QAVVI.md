# QuantumGuard × Qavvi: independent interoperability proof

This experimental add-on calls Qavvi's real bundled Readiness Action as a local verifier, rather than reimplementing its cryptography. It combines QuantumGuard's deterministic synthetic codec vectors with independently verified signed public examples. The key distinction is **decoding is not signature authentication**. A valid-looking synthetic mixed-signature envelope passes the QuantumGuard shape parser but is rejected by Qavvi. A one-byte mutation of the signed public example is also rejected.

## Reproduce

Node 24 and Python 3.10+ are required. No wallet, secrets, RPC, real assets, or paid service are used.

```sh
git clone https://github.com/qavvi/solana-readiness-action.git
git -C solana-readiness-action checkout bc585ea671e325c70ff6e84581a46f238b6774ca
python -B qavvi_probe.py --action-dir solana-readiness-action > qavvi-report.json
python -B -m unittest -q
```

The probe verifies SHA-256 for the official MIT-licensed bundle and three public fixtures before execution. It runs each check in a temporary directory with constrained Node filesystem permissions and a minimal environment. This is a local engineering experiment, not an absolute sandbox or a cryptographic security certification. See the [official action](https://github.com/qavvi/solana-readiness-action) for the verifier's scope.

## Measured results

- 11/11 expected policy and verification outcomes matched; 16 existing QuantumGuard unit tests also passed.
- The 3,995-byte mixed signer transfer verifies; fully migrated projection: 7,664 bytes, leaving 528 under the pinned action's 8,192-byte model.
- A 529-byte headroom requirement rejects the same transaction. The mixed signer plan still fits but does not bypass the all-PQ release gate.
- The public Edgenet result passes supported balance replay and the pinned zero-growth comparison.
- Incorrect baseline hash, corrupted signature and intentionally invalid synthetic signed envelope all fail closed.

Next step: automate cross-SDK release checks (Go, Solana Kit, Qavvi) and extend them to developer-supplied public expired fixtures, with a clear distinction between codec compatibility, authentication, replay and network finality. Funding would support a maintained CI integration and independent testing; no grant approval or commercial traction is claimed.
