"""Offline signed wire evidence bundles. Trust the signer out of band."""
import argparse, base64, binascii, hashlib, json, subprocess, tempfile, os, time
from strict_json import strict_loads
from evidence_errors import SchemaError, PolicyError, SignerError, IntegrityError, SignatureInvalid
from pathlib import Path
from datetime import datetime, timezone
from wire_verify import parse, classify, GROUPS, LIMIT
from validation_lab import CASES

def sha(b): return hashlib.sha256(b).hexdigest()
def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def read(p):
    with open(p,"rb") as f:
        b=f.read(8*1024*1024+1)
    if len(b)>8*1024*1024: raise ValueError("file too large")
    return b
def crypto(args):
    return subprocess.run(["openssl",*args],capture_output=True,check=True,timeout=15).stdout
def replay(report):
    if report.get("version")!="0.12.0": raise ValueError("unsupported report")
    expected_cases={(n,g):v for n,_,h,c in CASES for g,v in (("X25519",c),("X25519MLKEM768",h))}
    seen=set(); results=[]
    for row in report["cases"]:
        k=(row["fixture"],row["group"])
        if k in seen or k not in expected_cases or row["expected"] is not expected_cases[k]: raise ValueError("fixture mismatch")
        seen.add(k); statuses=[]
        for source in ("wire_openssl","wire_go"):
            w=row[source]; rebuilt={"complete":w["complete"],"capture_error":w["capture_error"]}
            for side in ("client","server"):
                original=w[side]; raw=base64.b64decode(original["base64"],validate=True)
                if len(raw)>LIMIT or sha(raw)!=original["sha256"]: raise ValueError("stream integrity")
                parsed=parse(raw,side=="server")
                if any(original[k]!=v for k,v in parsed.items()): raise ValueError("parsed evidence mismatch")
                rebuilt[side]=parsed
            statuses.append(classify(rebuilt,next(i for i,g in GROUPS.items() if g==row["group"]),row["expected"]))
        if statuses!=row["wire_status"]: raise ValueError("classification mismatch")
        results.append({"fixture":k[0],"group":k[1],"wire_status":statuses})
    if seen!=set(expected_cases): raise ValueError("missing cases")
    return results
def export(report_path,key,out,environment):
    raw=read(report_path); report=strict_loads(raw); replay(report)
    env=strict_loads(read(environment))
    with tempfile.TemporaryDirectory() as tmp:
        msg=Path(tmp)/"manifest"; sig=Path(tmp)/"sig"
        pub=crypto(["pkey","-in",str(key),"-pubout","-outform","DER"])
        manifest={"schema":"qa-wire-bundle-1","created":datetime.now(timezone.utc).isoformat(),"report_sha256":sha(raw),"report_bytes":len(raw),"signer_sha256":sha(pub),"environment":env,"provenance":"retrospective_export","signature_algorithm":"Ed25519"}
        msg.write_bytes(canonical(manifest))
        crypto(["pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(msg),"-out",str(sig)])
        bundle={"manifest":manifest,"report":base64.b64encode(raw).decode(),"signature":base64.b64encode(sig.read_bytes()).decode()}
        fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f: f.write(canonical(bundle))
# SubjectPublicKeyInfo içindeki AlgorithmIdentifier DER önekleri
ALGORITHMS={"Ed25519":bytes.fromhex("300506032b6570"),"ML-DSA-65":bytes.fromhex("300b0609608648016503040312")}
TIMING_NOTE="Wall-clock time of an OpenSSL subprocess, including process start-up; not a cryptographic benchmark."
# tests/fixtures/make_evidence_fixtures.py anahtarlarının SPKI SHA-256 kimlikleri.
# Bu anahtarlar kamuya açık etiketlerden türetilir; hiçbir güven yapılandırmasında kabul edilmemeli.
# Bu liste ek savunmadır; güvenin asıl kaynağı doğrulayıcıya dışarıdan verilen anahtarlardır.
KNOWN_TEST_KEY_FINGERPRINTS=frozenset({
    "3f52865826731163f89db823eebd8e0a71af4355a9dd3599a92bd710134ca654",  # Ed25519 fixture
    "9294bfa81dfe1bb566636aea45e24d2038c3f8d46bf0672ce70a64b0052e3e5c",  # ML-DSA-65 fixture
})
def reject_test_key(fingerprint,allow_test_keys):
    if not isinstance(allow_test_keys,bool): raise TypeError("allow_test_keys must be bool")
    if fingerprint in KNOWN_TEST_KEY_FINGERPRINTS and not allow_test_keys: raise SignerError("known public test key is never trusted")
LEGACY_NOTE="Pre-policy v0.13 bundle (qa-wire-bundle-1): single Ed25519 signature, not quantum-resistant, outside the signature-policy framework."

def spki_identity(der,alg):
    """SPKI DER'in beklenen algoritmaya ait olduğunu doğrular ve SHA-256 kimliğini döndürür."""
    if alg not in ALGORITHMS: raise SignerError("unsupported key algorithm")
    # Dış SEQUENCE başlığından hemen sonra birebir AlgorithmIdentifier gelmeli
    offset=2
    if len(der)<2 or der[0]!=48: raise SignerError("public key is not SPKI")
    if der[1]&128: offset+=der[1]&127
    if not der[offset:].startswith(ALGORITHMS[alg]): raise SignerError("wrong key algorithm")
    return sha(der)
def public_der(path,private=False):
    """Anahtar dosyasından SPKI DER üretir; okunamayan anahtar SignerError olur."""
    try: return crypto(["pkey",*([] if private else ["-pubin"]),"-in",str(path),"-pubout","-outform","DER"])
    except (subprocess.CalledProcessError,OSError) as exc: raise SignerError("unreadable public key") from exc
def require_fields(obj,spec,what,exact=False):
    """Alanların varlığını ve tiplerini kontrol eder; exact=True ise ek alanları da reddeder."""
    if not isinstance(obj,dict): raise SchemaError(f"{what} must be an object")
    if exact and set(obj)!=set(spec): raise SchemaError(f"{what} fields")
    for name,kind in spec.items():
        value=obj.get(name)
        # bool, int'in alt sınıfıdır; sayı alanlarında kabul edilmez
        if not isinstance(value,kind) or (kind is int and isinstance(value,bool)): raise SchemaError(f"{what}.{name}")
    return obj
def b64field(value,what):
    if not isinstance(value,str): raise SchemaError(f"{what} must be a string")
    try: return base64.b64decode(value,validate=True)
    except binascii.Error as exc: raise SchemaError(f"{what} is not base64") from exc
def check_report(raw,m):
    if len(raw)!=m["report_bytes"] or sha(raw)!=m["report_sha256"]: raise IntegrityError("report integrity")
def openssl_verify(pubkey,message,signature):
    """Ham imzayı OpenSSL ile doğrular; başarısızlık SignatureInvalid olarak raporlanır."""
    with tempfile.TemporaryDirectory() as tmp:
        msg=Path(tmp)/"manifest"; sig=Path(tmp)/"signature"
        msg.write_bytes(message); sig.write_bytes(signature)
        start=time.perf_counter()
        try: crypto(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(pubkey),"-in",str(msg),"-sigfile",str(sig)])
        except subprocess.CalledProcessError as exc: raise SignatureInvalid("signature verification failed") from exc
        return round((time.perf_counter()-start)*1000,3)
MANIFEST_V1={"schema":str,"signature_algorithm":str,"signer_sha256":str,"report_sha256":str,"report_bytes":int}
def verify(path,pubkey,*,allow_legacy,allow_test_keys=False):
    """v0.13 legacy bundle doğrulaması. Legacy kabulü allow_legacy=True ile açıkça istenmelidir."""
    if allow_legacy is not True:
        if not isinstance(allow_legacy,bool): raise TypeError("allow_legacy must be bool")
        raise PolicyError("legacy v0.13 bundles require explicit allow_legacy=True")
    bundle=require_fields(strict_loads(read(path)),{"manifest":dict,"report":str,"signature":str},"bundle",exact=True)
    m=require_fields(bundle["manifest"],MANIFEST_V1,"manifest")
    if m["schema"]!="qa-wire-bundle-1" or m["signature_algorithm"]!="Ed25519": raise SchemaError("schema")
    signer=spki_identity(public_der(pubkey),"Ed25519")
    if signer!=m["signer_sha256"]: raise SignerError("signer mismatch")
    reject_test_key(signer,allow_test_keys)
    raw=b64field(bundle["report"],"report"); check_report(raw,m)
    openssl_verify(pubkey,canonical(m),b64field(bundle["signature"],"signature"))
    return {"format":"qa-wire-bundle-1","legacy":True,"assurance_label":"legacy-v0.13-ed25519","legacy_note":LEGACY_NOTE,"signature_verified":True,"report_integrity":True,"wire_replay":replay(strict_loads(raw)),"signer_sha256":signer,"limitations":["Signer trust requires an independently obtained public key.","Signature attests exported bytes, not original capture time or truth.","Replay checks wire classifications only, not encrypted handshake or client logs."]}
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest="mode",required=True)
    e=sub.add_parser("export"); e.add_argument("report"); e.add_argument("key"); e.add_argument("output"); e.add_argument("environment")
    v=sub.add_parser("verify"); v.add_argument("bundle"); v.add_argument("public_key")
    # Legacy v0.13 formatı yalnızca açık onayla doğrulanır
    v.add_argument("--allow-legacy",action="store_true",help="accept the legacy v0.13 Ed25519-only format")
    a=p.parse_args()
    if a.mode=="export": export(a.report,a.key,a.output,a.environment)
    else: print(json.dumps(verify(a.bundle,a.public_key,allow_legacy=a.allow_legacy),indent=2))
if __name__=="__main__": main()
