"""Fail closed and identify the laboratory gate that failed."""
import json
import sys

with open(sys.argv[1]) as f:
    report = json.load(f)
checks = {}
for name in ('wire', 'cross', 'validation'):
    section = report[name]
    counts = section['counts']
    checks[name] = counts['FAIL'] == 0 and counts['INCONCLUSIVE'] == 0
    print(name, counts)
    for row in section.get('cases', []):
        if row.get('status') != 'PASS':
            print(json.dumps({k: row[k] for k in ('fixture', 'case', 'repeat', 'group', 'status', 'wire_status', 'expected', 'observed', 'error') if k in row}))
for name in ('fire', 'lifecycle'):
    checks[name] = bool(report[name]['passed'])
checks['signatures'] = all(s['verified'] for s in report['verification']['signatures'].values())
for name, passed in checks.items():
    print(name, 'PASS' if passed else 'FAIL')
sys.exit(0 if all(checks.values()) else 1)
