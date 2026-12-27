"""Offline interoperability receipt for QuantumGuard and Qavvi Readiness Action.

Uses only pinned public expired/synthetic fixtures, no wallet or RPC. This is
not a security audit. Run: python -B qavvi_probe.py --action-dir <checkout>
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from pq_compat import fixtures, shape

PIN = 'bc585ea671e325c70ff6e84581a46f238b6774ca'
BUNDLE = 'f29628e82b8baf50f6eb27074b8eba98f16304564d89e4e6c5e2c1e44252ac82'
PUBLIC = {'legacy-transfer.bin':'b38f7be43f37e44d2e565694d596abddc22f94d8e89327565ca18ad103fd4424',
          'mixed-transfer.bin':'d246626477b5a76ecb022f4fd61a63c4438fcc7ff09a6ec8afbfa45c15296347',
          'readiness-transfer.json':'4d7cba9633dffaa285035452737f13502359b6197c573109f03c107d7e2b33a5'}

def sha(b): return hashlib.sha256(b).hexdigest()

def run(root, node='node'):
    root = Path(root).resolve()
    entry = root / 'dist/index.mjs'
    if sha(entry.read_bytes()) != BUNDLE: raise ValueError('Qavvi action bundle pin mismatch')
    blobs = {name:(root/'fixtures'/name).read_bytes() for name in PUBLIC}
    if any(sha(blobs[k]) != v for k,v in PUBLIC.items()): raise ValueError('Qavvi public fixture pin mismatch')
    with tempfile.TemporaryDirectory(prefix='qg-qavvi-') as name:
        work = Path(name).resolve()
        for k,b in blobs.items(): (work/k).write_bytes(b)
        mutated = bytearray(blobs['mixed-transfer.bin']); mutated[-1] ^= 1
        (work/'corrupt.bin').write_bytes(mutated)
        dummy = base64.b64decode(fixtures()['v2-mixed']['wire_base64'])
        (work/'dummy.bin').write_bytes(dummy)
        tests = [
          ('legacy-accepted','legacy-transfer.bin',{}, {'passed':'true','signatures-verified':'true','projected-bytes':'3898'}),
          ('mixed-accepted','mixed-transfer.bin',{}, {'passed':'true','signatures-verified':'true','projected-bytes':'7664','remaining-bytes':'528'}),
          ('exact-headroom','mixed-transfer.bin',{'MIN-FREE':'528'}, {'passed':'true','remaining-bytes':'528'}),
          ('headroom-plus-one','mixed-transfer.bin',{'MIN-FREE':'529'}, {'passed':'false','issues':'insufficient-room'}),
          ('mixed-plan','mixed-transfer.bin',{'SIGNER-PLAN':'ML-DSA-44,Ed25519','REQUIRE-ML-PAYER':'true'}, {'passed':'true','plan-projected-bytes':'3995','plan-remaining-bytes':'4197'}),
          ('all-pq-required','mixed-transfer.bin',{'REQUIRE-ML':'true'}, {'passed':'false','issues':'ed25519-present'}),
          ('signed-byte-mutation','corrupt.bin',{}, {'passed':'false','issues':'invalid-transaction'}),
          ('codec-shape-is-not-authentication','dummy.bin',{}, {'passed':'false','issues':'invalid-transaction'}),
          ('public-replay','readiness-transfer.json',{'REQUIRE-ML':'true','REQUIRE-REPLAY':'true'}, {'passed':'true','balance-replay-verified':'true'}),
          ('pinned-zero-growth','readiness-transfer.json',{'BASELINE':'legacy-transfer.bin','BASELINE-SHA256':PUBLIC['legacy-transfer.bin'],'MAX-GROWTH':'0','REQUIRE-ML':'true','REQUIRE-REPLAY':'true'}, {'passed':'true','baseline-pinned':'true','projected-growth-bytes':'0'}),
          ('wrong-baseline-pin','readiness-transfer.json',{'BASELINE':'legacy-transfer.bin','BASELINE-SHA256':'0'*64,'MAX-GROWTH':'0'}, {'passed':'false','issues':'invalid-baseline'})]
        results=[]
        for ident,filename,opts,expected in tests:
            out=work/'result.txt'; out.write_text('')
            env={k:os.environ[k] for k in ('SystemRoot','PATH','TEMP','TMP') if k in os.environ}
            env.update(GITHUB_WORKSPACE=str(work),GITHUB_OUTPUT=str(out),INPUT_TRANSACTION=filename)
            env.update({'INPUT_'+k:v for k,v in opts.items()})
            proc=subprocess.run([node,'--permission','--allow-fs-read='+str(root),'--allow-fs-read='+str(work),'--allow-fs-write='+str(out),str(entry)],cwd=work,env=env,capture_output=True,timeout=30)
            actual=dict(line.split('=',1) for line in out.read_text().splitlines() if '=' in line)
            ok=all(actual.get(k)==v for k,v in expected.items()) and proc.returncode == (0 if expected['passed']=='true' else 1)
            results.append({'id':ident,'fixture_sha256':sha((work/filename).read_bytes()),'expected':expected,'actual':actual,'exit':proc.returncode,'matched':ok})
        report={'schema':'quantumguard.qavvi-interoperability.v1','source':'https://github.com/qavvi/solana-readiness-action/tree/'+PIN,'bundle_sha256':BUNDLE,'public_fixtures':PUBLIC,'runtime':subprocess.check_output([node,'--version'],text=True).strip(),'dummy_codec_shape_pass':shape(dummy)==fixtures()['v2-mixed']['expected'],'checks':results,'passed':all(r['matched'] for r in results),'limitations':['Public expired/synthetic examples only. No live transaction or network finality.','Qavvi action verification and QuantumGuard envelope parsing are distinct checks; no complete protocol certification.','Node permissions constrain local file access, not an absolute sandbox.']}
        report['receipt_sha256']=sha(json.dumps(report,sort_keys=True,separators=(',',':')).encode())
        return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--action-dir',required=True);p.add_argument('--node',default='node');a=p.parse_args()
    report=run(a.action_dir,a.node)
    print(json.dumps(report,indent=2));raise SystemExit(0 if report['passed'] else 1)
