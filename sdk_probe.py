"""Independent, offline Solana Go SDK compatibility probe for QuantumGuard.

Tested SDK: https://github.com/solana-foundation/solana-go (Apache-2.0),
commit 4f34c4daa22a71a1a7976431342e0d5b1f2706b1, Go 1.26.0.
Do not use the test fixtures as transactions: signatures are deliberately invalid.
The report measures decoder behavior, not signature security, RPC submission,
mainnet readiness, or all SDK releases. A rejected v2 discriminator is a migration
finding, not a bug or vulnerability in a pre-v2 SDK.

Reproduce (review the public SDK source before building):
    git clone https://github.com/solana-foundation/solana-go.git
    git -C solana-go checkout 4f34c4daa22a71a1a7976431342e0d5b1f2706b1
    python sdk_probe.py --sdk-dir solana-go --go go > sdk-observations.json
The Go tool may download pinned build dependencies. No chain RPC, wallet, or
secrets are used by the adapter. Use --offline after caching dependencies.

Observed on 2026-12-26: v1 decoded and round-tripped exactly, all seven
0x82 vectors explicitly rejected at the discriminator, 0x83 rejected. The decoder
therefore does not exercise v2-specific malformed-signature handling. The
separate read-only Edgenet probe observed healthy Agave 5.0.0-alpha.2 and four
empty confirmed blocks, not a real v2 transaction or end-to-end compatibility.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

from pq_compat import fixtures

PIN = "4f34c4daa22a71a1a7976431342e0d5b1f2706b1"
SDK = "https://github.com/solana-foundation/solana-go"
GO_ADAPTER = r'''
// Standalone offline QuantumGuard adapter for a pinned Solana Go SDK.
// This does not sign, verify signatures, connect to RPC, or submit anything.
package main

import (
    "bytes"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "io"
    "os"
    "sort"

    solana "github.com/gagliardetto/solana-go"
)

type fixture struct { Wire string `json:"wire_base64"`; Digest string `json:"wire_sha256"` }
type bundle struct { Fixtures map[string]fixture `json:"fixtures"` }
type observation struct {
    ID string `json:"id"`
    SHA string `json:"wire_sha256"`
    WireBytes int `json:"wire_bytes"`
    Decoded bool `json:"decoded"`
    Version *int `json:"sdk_message_version_enum,omitempty"`
    Signatures *int `json:"signature_count,omitempty"`
    MessageBytes *int `json:"message_bytes,omitempty"`
    ExactRoundTrip *bool `json:"exact_roundtrip,omitempty"`
    Error string `json:"error,omitempty"`
}

func inspect(id string, f fixture) (o observation) {
    o.ID = id
    raw, err := base64.StdEncoding.Strict().DecodeString(f.Wire)
    if err != nil { o.Error = "invalid fixture base64"; return }
    digest := sha256.Sum256(raw); o.SHA = hex.EncodeToString(digest[:]); o.WireBytes = len(raw)
    if o.SHA != f.Digest { o.Error = "fixture SHA mismatch"; return }
    if len(raw) > 16000 { o.Error = "adapter input safety cap"; return }
    defer func(){ if e:=recover(); e!=nil { o.Error=fmt.Sprintf("SDK panic: %v",e); o.Decoded=false } }()
    tx, err := solana.TransactionFromBytes(raw)
    if err != nil { o.Error=err.Error(); return }
    o.Decoded=true; v:=int(tx.Message.GetVersion()); o.Version=&v; n:=len(tx.Signatures); o.Signatures=&n
    msg,err:=tx.Message.MarshalBinary(); if err!=nil {o.Error="message marshal: "+err.Error();return}; l:=len(msg);o.MessageBytes=&l
    enc,err:=tx.MarshalBinary(); if err!=nil {o.Error="transaction marshal: "+err.Error();return}; match:=bytes.Equal(enc,raw);o.ExactRoundTrip=&match
    return
}

func main(){
    const capBytes=1_000_000
    data,err:=io.ReadAll(io.LimitReader(os.Stdin,capBytes+1));if err!=nil||len(data)>capBytes{fmt.Fprintln(os.Stderr,"fixture input too large/unreadable");os.Exit(2)}
    var b bundle;if err=json.Unmarshal(data,&b);err!=nil||len(b.Fixtures)==0||len(b.Fixtures)>64{fmt.Fprintln(os.Stderr,"invalid fixture bundle");os.Exit(2)}
    ids:=make([]string,0,len(b.Fixtures));for id:=range b.Fixtures{ids=append(ids,id)};sort.Strings(ids)
    out:=make([]observation,0,len(ids));for _,id:=range ids{out=append(out,inspect(id,b.Fixtures[id]))}
    enc:=json.NewEncoder(os.Stdout);enc.SetIndent("","  ");if err=enc.Encode(out);err!=nil{os.Exit(2)}
}
'''


def run_probe(sdk_dir, go="go", offline=False):
    sdk_dir = pathlib.Path(sdk_dir).resolve(strict=True)
    def git(*args):
        return subprocess.check_output(["git", "-C", str(sdk_dir), *args], text=True,
                                       timeout=15).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain", "--untracked-files=all") or git("ls-files", "--others", "--ignored", "--exclude-standard"):
        raise ValueError("SDK must be the exact pinned, clean source checkout")
    if "Apache License" not in (sdk_dir / "LICENSE").read_text(encoding="utf-8"):
        raise ValueError("unexpected SDK license")
    if "module github.com/gagliardetto/solana-go" not in (sdk_dir / "go.mod").read_text(encoding="utf-8"):
        raise ValueError("unexpected SDK module identity")
    go_exec = shutil.which(go) or (str(pathlib.Path(go).resolve()) if pathlib.Path(go).is_file() else None)
    if not go_exec:
        raise ValueError("Go 1.26+ toolchain not found")
    env = dict(os.environ)
    env["GOTOOLCHAIN"] = "local"
    env["GOWORK"] = "off"
    if offline:
        env["GOPROXY"] = "off"
    version = subprocess.check_output([go_exec, "version"], text=True, timeout=15).strip()
    with tempfile.TemporaryDirectory(prefix="quantumguard-sdk-probe-") as temp:
        td = pathlib.Path(temp)
        path = json.dumps(sdk_dir.as_posix())
        (td / "go.mod").write_text("module quantumguard-probe\n\ngo 1.26.0\n\n"
           "require github.com/gagliardetto/solana-go v0.0.0\n"
           f"replace github.com/gagliardetto/solana-go => {path}\n", encoding="utf-8")
        shutil.copyfile(sdk_dir / "go.sum", td / "go.sum")
        (td / "main.go").write_text(GO_ADAPTER, encoding="utf-8")
        payload = json.dumps({"fixtures": fixtures()}).encode("utf-8")
        p = subprocess.run([go_exec, "run", "-mod=mod", "."], cwd=td, env=env,
                           input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=240, check=True)
        observations = json.loads(p.stdout)
    expected = fixtures()
    if len(observations) != len(expected) or {r["id"] for r in observations} != set(expected):
        raise ValueError("SDK adapter did not return every fixture exactly once")
    for r in observations:
        if r["wire_sha256"] != expected[r["id"]]["wire_sha256"]:
            raise ValueError("SDK adapter reported a wrong fixture digest")
    report = {"schema":"quantumguard.sdk-observations.v1", "sdk":SDK,
              "sdk_commit":PIN, "sdk_license":"Apache-2.0", "go_version":version,
              "profile":"invalid synthetic signatures; offline parser only", "observations":observations}
    canonical = json.dumps(report,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    report["receipt_sha256"]=hashlib.sha256(canonical).hexdigest()
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sdk-dir",type=pathlib.Path,required=True)
    p.add_argument("--go",default="go")
    p.add_argument("--offline",action="store_true",help="use already-verified cached dependencies only")
    args=p.parse_args()
    print(json.dumps(run_probe(args.sdk_dir,args.go,args.offline),indent=2))


if __name__ == "__main__":
    main()
