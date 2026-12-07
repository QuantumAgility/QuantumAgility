#!/usr/bin/env bash
# Runtime image içeriği denetimi: test kodu, fixture, sshd ve gizli/yerel dosyalar bulunmamalı;
# uygulama modülleri import edilebilmeli ve build manifest'i runtime varyantını göstermeli.
# Kullanım: tools/check_runtime_image.sh <runtime-image>
set -euo pipefail
IMAGE="${1:?runtime image required}"
docker run --rm --network none --entrypoint python \
  -e DJANGO_SECRET_KEY=check-only -e POSTGRES_PASSWORD=check-only -e QA_BROKER_URL=memory:// "${IMAGE}" -c '
import glob, json, os, sys, importlib
problems = []
forbidden_paths = ["/app/tests", "/app/tools", "/app/docs", "/app/deploy", "/app/.github", "/app/.git",
                   "/app/reports", "/app/secrets", "/app/data", "/app/assurance-local",
                   "/app/scans/testing.py", "/app/scans/tests.py", "/usr/sbin/sshd", "/app/requirements.txt"]
problems += [f"present: {p}" for p in forbidden_paths if os.path.exists(p)]
patterns = ["/app/**/test_*.py", "/app/**/*make_evidence_fixtures*", "/app/**/.env*", "/app/**/*.pem", "/app/**/*.key",
            "/app/**/*.p12", "/app/**/*network-policy*.json", "/app/**/Dockerfile*", "/app/**/compose*.yaml", "/app/**/*.sqlite3"]
for pattern in patterns:
    problems += [f"present: {p}" for p in glob.glob(pattern, recursive=True)]
manifest = json.load(open("/app/BUILD-MANIFEST.json"))
if manifest.get("variant") != "runtime": problems.append("manifest variant is not runtime")
if manifest.get("reproducibility", {}).get("byte_for_byte") != "not verified": problems.append("manifest must not claim byte-for-byte reproducibility")
if manifest.get("provenance", {}).get("attestation") != "none": problems.append("manifest must state it is not an attestation")
for key in ("source_commit", "source_tree_sha256", "base_images", "python_version", "openssl_version", "openssh_version", "go_version", "dependency_lock", "build_architecture"):
    if not manifest.get(key): problems.append(f"manifest missing {key}")
if "@sha256:" not in manifest["base_images"]["debian"] or "@sha256:" not in manifest["base_images"]["go"]:
    problems.append("base images not pinned by digest")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "quantumweb.settings")
import django; django.setup()
for module in ("scanner", "lab_pipeline", "evidence_bundle", "pq_signing", "key_lifecycle", "netpolicy", "sshkeys", "sni",
               "boundedproc", "strict_json", "scans.tasks", "scans.targets", "scans.workspace", "scans.job_views"):
    try:
        importlib.import_module(module)
    except Exception as exc:
        problems.append(f"import {module}: {type(exc).__name__}: {exc}")
if not os.path.exists("/usr/local/bin/go-probe"): problems.append("go-probe missing")
# Gunicorn forwarder güveni kapalı (proxy güveni yalnızca Django middleware içinde)
if os.environ.get("FORWARDED_ALLOW_IPS", None) != "": problems.append("FORWARDED_ALLOW_IPS must be empty in the runtime image")
from gunicorn.config import Config as _GC
if _GC().forwarded_allow_ips: problems.append(f"gunicorn trusts forwarders: {_GC().forwarded_allow_ips}")
# Uygulama kullanıcısı kaynak kodu, manifest dosyasını, bağımlılıkları ve araçları değiştirememeli
if os.getuid() != 65534: problems.append(f"runtime user is uid {os.getuid()}, expected 65534")
for path in ("/app/scanner.py", "/app/BUILD-MANIFEST.json", "/app/scans/tasks.py", "/app/quantumweb/settings.py",
             "/opt/qa/lib/python3.13/site-packages/django/__init__.py", "/usr/local/bin/go-probe"):
    st = os.stat(path)
    if st.st_uid != 0: problems.append(f"not root-owned: {path}")
    try:
        open(path, "ab").close(); problems.append(f"writable by runtime user: {path}")
    except PermissionError:
        pass
for directory in ("/app", "/app/scans", "/app/staticfiles", "/opt/qa/lib/python3.13/site-packages", "/usr/local/bin"):
    try:
        open(os.path.join(directory, ".qa-write-probe"), "wb").close(); problems.append(f"directory writable: {directory}")
    except PermissionError:
        pass
try:
    with open("/tmp/.qa-write-probe", "wb") as handle: handle.write(b"x")
    os.unlink("/tmp/.qa-write-probe")
except OSError:
    problems.append("/tmp is not writable")
if not os.path.exists("/app/staticfiles/.prebuilt"): problems.append("static files were not collected at build time")
import subprocess
check = subprocess.run(["/opt/qa/bin/pip", "check"], capture_output=True, text=True)
if check.returncode != 0: problems.append("pip check: " + check.stdout.strip()[:200])
if problems:
    print("\n".join(problems)); sys.exit(1)
m = manifest
print("runtime image ok: commit=%s python=%s openssl=%s lock=%s" % (m["source_commit"][:12], m["python_version"], m["openssl_version"].split()[1], m["dependency_lock"]["sha256"][:12]))
'
docker run --rm --network none --entrypoint python -e DJANGO_SECRET_KEY=check-only -e POSTGRES_PASSWORD=check-only \
  -e QA_BROKER_URL=memory:// "${IMAGE}" manage.py check 2>&1 | tail -1
