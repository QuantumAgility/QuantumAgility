"""Verify exact CI scan evidence against a pinned, signed review."""
import hashlib
import json
import sys
from pathlib import Path
from signed_vex_gate import verified_document, filter_report
from security_gate import check

reports, review = map(Path, sys.argv[1:3])
doc = verified_document(review / 'scoped.openvex.json', review / 'scoped.sigstore.json', 'security/vex/review-key.pub')
baseline = json.loads(Path('security/high-baseline.json').read_text())
manifest = []
for variant in ('runtime', 'probe'):
    raw = reports / f'{variant}.raw.json'
    report = json.loads(raw.read_text())
    image = report['Metadata']['ImageID']
    filtered, removed = filter_report(report, doc, image, variant)
    if check(filtered, baseline):
        raise SystemExit(f'Unreviewed findings: {variant}')
    output = reports / f'{variant}.filtered.json'
    output.write_text(json.dumps(filtered))
    print(f'SIGNED_GATE_PASS {variant} {image} reviewed={len(removed)}')
    for p in (raw, output):
        manifest.append(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}')
for name in ('scoped.openvex.json', 'scoped.sigstore.json'):
    p = reports / name
    p.write_bytes((review / name).read_bytes())
    manifest.append(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {name}')
(reports / 'SHA256SUMS').write_text('\n'.join(manifest)+'\n')
