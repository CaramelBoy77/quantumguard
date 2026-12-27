// QuantumGuard: offline comparison of pinned stable and experimental Solana Kit codecs.
// This measures syntax, byte round trips and size guards only; dummy signatures
// are intentionally invalid. Never submit the fixtures or interpret a populated
// signature slot as cryptographic verification. No network or wallet calls here.
// Reproduce in a scratch directory with Node >=20.18:
// npm install --ignore-scripts --no-audit --no-fund @solana/transactions@8.7.0-experimental-20261222145545 stable-transactions@npm:@solana/transactions@8.7.0
// python /path/to/quantumguard/pq_compat.py vectors | node js_probe.mjs
import fs from 'node:fs';
import crypto from 'node:crypto';
import * as experimental from '@solana/transactions';
import * as stable from 'stable-transactions';

const specs = [
  {label:'experimental', path:'node_modules/@solana/transactions', version:'8.7.0-experimental-20261222145545', integrity:'sha512-DeeZBUmZXwa+MC8Ji9WjJpx7vgeKe6uBVCvTdmBAF8LOn5oCSWjRbFziWV9M8W+kEjUjaxdOBrrziosf9rZC2w==', api:experimental},
  {label:'stable', path:'node_modules/stable-transactions', version:'8.7.0', integrity:'sha512-4S752dzLB8E7aajZgJmO9bO1hEzsUyZ1psYpLrhFZbh+m7vh8L6LVdiow8IbyWeyqyWm+rRS2BtyqFmBRtZ9Kg==', api:stable}
];
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const lockBytes=fs.readFileSync(new URL('./package-lock.json',import.meta.url));
const lock=JSON.parse(lockBytes);
for (const s of specs) {
  const entry=lock.packages?.[s.path];
  const manifest=JSON.parse(fs.readFileSync(new URL('./'+s.path+'/package.json',import.meta.url)));
  if(entry?.version!==s.version || entry?.integrity!==s.integrity || manifest.version!==s.version || manifest.name!=='@solana/transactions' || manifest.license!=='MIT') throw new Error('SDK pin or license mismatch: '+s.label);
}
const rawInput=fs.readFileSync(0);
if(rawInput.length>1_000_000) throw new Error('fixture bundle too large');
const fixtures=JSON.parse(rawInput).fixtures;
if(!fixtures || Object.keys(fixtures).length!==9) throw new Error('expected nine QuantumGuard vectors');
const decoded=[];
for (const s of specs) for(const [id,f] of Object.entries(fixtures)) {
  const raw=Buffer.from(f.wire_base64,'base64');
  if(raw.toString('base64')!==f.wire_base64 || sha(raw)!==f.wire_sha256 || raw.length>16000) throw new Error('invalid fixture: '+id);
  const o={sdk:s.label,id,wire_sha256:sha(raw),wire_bytes:raw.length,decoded:false};
  try {
    const [tx,offset]=s.api.getTransactionDecoder().read(raw,0);
    o.decoded=true;
    o.read_bytes=offset;
    o.message_bytes=tx.messageBytes.length;
    o.wire_version=tx.messageBytes[0]&127;
    o.signature_slot_lengths=Object.values(tx.signatures).map(v=>v?.length??null);
    o.exact_roundtrip=Buffer.from(s.api.getTransactionEncoder().encode(tx)).equals(raw);
    o.sdk_size_limit=s.api.getTransactionSizeLimit(tx);
    o.within_size_limit=s.api.isTransactionWithinSizeLimit(tx);
    o.fully_signed_flag=s.api.isFullySignedTransaction(tx);
  } catch(e) {o.error_name=e.name;o.error_code=e.context?.__code??null;o.error_message=String(e.message).slice(0,240);}
  decoded.push(o);
}
const report={schema:'quantumguard.js-sdk-observations.v1', source:'https://github.com/anza-xyz/kit', npm_package:'@solana/transactions', license:'MIT', runtime:process.version, lock_sha256:sha(lockBytes), packages:specs.map(({label,version,integrity})=>({label,version,integrity})), fixture_bundle_sha256:sha(rawInput), profile:'offline codec and size guard; invalid synthetic signatures, no cryptographic verification', observations:decoded};
report.receipt_sha256=sha(JSON.stringify(report));
console.log(JSON.stringify(report,null,2));
