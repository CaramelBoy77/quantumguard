"""Deterministic, offline compatibility vectors for Solana SIMD-0759.

These synthetic wire-shape vectors contain deliberately invalid signatures.
They test parsing only; never submit them to a network. They are NOT an
implementation of ML-DSA, transaction validation, or a security audit.
Usage: python pq_compat.py vectors | export to an adapter; then
       python pq_compat.py receipt adapter-results.json
       python pq_compat.py selftest
Adapter results: JSON object keyed by vector id. Each value must contain
exactly the expected shape (or error code) emitted by `vectors`.
Sources: Solana foundation SIMD-0385, SIMD-0759, and SIMD-0742.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path

SCHEMA = 'quantumguard.compatibility.v1'
SOURCES = [
    'https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md',
    'https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0759-typed-transaction-signers.md',
    'https://solana.com/upgrades/post-quantum-transaction-signing',
]
SCHEME_LENGTHS = {0: (0, 0, 64), 1: (1, 1312, 2420)}
LIMIT = 8192  # Edgenet deployment profile, not a mainnet guarantee.


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def message(version, signers=1, payload=b''):
    # Minimal synthetic v1-compatible layout: header, empty config, lifetime,
    # distinct inline accounts, instruction header and payload. No real keys.
    addresses = b''.join(bytes([i + 1]) * 32 for i in range(signers + 1))
    return (bytes([0x80 | version, signers, 0, 1]) + bytes(4) + bytes(32)
            + bytes([1, signers + 1]) + addresses
            + bytes([signers, 0]) + len(payload).to_bytes(2, 'little') + payload)


def typed(scheme):
    # Fixed dummy bytes, NOT cryptographically valid or derived from a key.
    bump, pk, sig = SCHEME_LENGTHS[scheme]
    return bytes([scheme]) + bytes(bump + pk + sig)


def shape(raw):
    """Parse bounded v1/v2 shape only; not sanitization or authentication."""
    def fail(code): return {'error': code}
    if len(raw) > LIMIT: return fail('SIZE_LIMIT')
    if not raw or raw[0] not in (0x81, 0x82): return fail('UNSUPPORTED_VERSION')
    if len(raw) < 42: return fail('TRUNCATED_HEADER')
    version, n, readonly_signers, readonly_unsigned = raw[0] & 127, raw[1], raw[2], raw[3]
    count_ix, count_addr = raw[40], raw[41]
    if not 1 <= n <= 12 or readonly_signers >= n or n + readonly_unsigned > count_addr:
        return fail('INVALID_HEADER')
    if count_ix > 64 or count_addr > 96: return fail('LIMIT_COUNTS')
    mask = int.from_bytes(raw[4:8], 'little')
    # Only mask=0 is covered by this compatibility profile. Fail closed.
    if mask: return fail('CONFIG_NOT_COVERED')
    pos = 42 + 32 * count_addr
    headers_end = pos + 4 * count_ix
    if headers_end > len(raw): return fail('TRUNCATED_MESSAGE')
    payload_sizes = []
    for i in range(pos, headers_end, 4):
        if raw[i] >= count_addr: return fail('INVALID_PROGRAM_INDEX')
        payload_sizes.append((raw[i+1], int.from_bytes(raw[i+2:i+4], 'little')))
    pos = headers_end
    for account_count, data_count in payload_sizes:
        end = pos + account_count + data_count
        if end > len(raw): return fail('TRUNCATED_MESSAGE')
        if any(a >= count_addr for a in raw[pos:pos+account_count]): return fail('INVALID_ACCOUNT_INDEX')
        pos = end
    message_bytes = pos
    schemes = []
    for _ in range(n):
        if version == 1:
            scheme, prefix = 0, 0
        else:
            if pos >= len(raw): return fail('TRUNCATED_SIGNATURE')
            scheme, prefix = raw[pos], 1
        if scheme not in SCHEME_LENGTHS: return fail('UNKNOWN_SCHEME')
        bump, pk, sig = SCHEME_LENGTHS[scheme]
        end = pos + prefix + bump + pk + sig
        if end > len(raw): return fail('TRUNCATED_SIGNATURE')
        schemes.append({'scheme': scheme, 'inline_bytes': end-pos, 'signature_bytes': sig})
        pos = end
    if pos != len(raw): return fail('TRAILING_BYTES')
    return {'version': version, 'message_bytes': message_bytes, 'wire_bytes': len(raw), 'signers': schemes}


def fixtures():
    v1 = message(1) + bytes(64)
    ed = message(2) + typed(0)
    pq = message(2) + typed(1)
    mixed = message(2, 2) + typed(0) + typed(1)
    def expected(version, m, wire, schemes):
        return {'version': version, 'message_bytes': m, 'wire_bytes': wire,
                'signers': [{'scheme':s,'inline_bytes':l,'signature_bytes':z} for s,l,z in schemes]}
    cases = [
        ('v1-ed25519', v1, expected(1,110,174,[(0,64,64)])),
        ('v2-ed25519', ed, expected(2,110,175,[(0,65,64)])),
        ('v2-ml-dsa-44', pq, expected(2,110,3844,[(1,3734,2420)])),
        ('v2-mixed', mixed, expected(2,142,3941,[(0,65,64),(1,3734,2420)])),
        ('unknown-scheme', message(2)+b'\xff'+bytes(64), {'error':'UNKNOWN_SCHEME'}),
        ('truncated-pq', pq[:-1], {'error':'TRUNCATED_SIGNATURE'}),
        ('trailing-byte', pq+b'\x00', {'error':'TRAILING_BYTES'}),
        ('oversize', message(2,payload=bytes(4400))+typed(1), {'error':'SIZE_LIMIT'}),
        ('unsupported-version', b'\x83'+bytes(100), {'error':'UNSUPPORTED_VERSION'}),
    ]
    return {name:{'wire_base64':base64.b64encode(raw).decode('ascii'),
                  'wire_sha256':digest(raw),'expected':exp} for name,raw,exp in cases}


def receipt(results):
    vectors = fixtures()
    if not isinstance(results, dict): raise ValueError('adapter results must be an object')
    unknown = sorted(set(results)-set(vectors))
    tests = [{'id':name, 'wire_sha256':v['wire_sha256'],
              'passed': name in results and results[name] == v['expected']}
             for name,v in vectors.items()]
    body = {'schema':SCHEMA,'profile':'synthetic-wire-shape-only','source_urls':SOURCES,
            'tests':tests,'unknown_ids':unknown,'passed':all(t['passed'] for t in tests) and not unknown,
            'limitations':['No cryptographic verification. Invalid dummy signatures.',
                           'No network, custody, keys, transaction construction or asset migration.',
                           'No assertion of mainnet support. Adapter self-report is not an independent attestation.']}
    body['receipt_sha256'] = digest(canonical(body))
    return body


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    sub.add_parser('vectors'); sub.add_parser('selftest')
    q=sub.add_parser('receipt'); q.add_argument('file',type=Path)
    args=p.parse_args(argv)
    if args.command=='vectors':
        print(json.dumps({'schema':SCHEMA,'fixtures':fixtures(),'warning':'synthetic invalid signatures; never submit'},indent=2)); return 0
    if args.command=='selftest':
        observed={k:shape(base64.b64decode(v['wire_base64'],validate=True)) for k,v in fixtures().items()}
    else:
        if args.file.stat().st_size>1_000_000: p.error('adapter results file too large')
        observed=json.loads(args.file.read_text(encoding='utf-8'))
    result=receipt(observed); print(json.dumps(result,indent=2)); return 0 if result['passed'] else 1

if __name__=='__main__': raise SystemExit(main())
