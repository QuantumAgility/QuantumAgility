# syntax=docker/dockerfile:1
# Base image'lar doğrulanmış digest ile sabitlenmiştir; güncelleme prosedürü: docs/reproducible-builds.md
# Hedefler: "runtime" (varsayılan, production) ve "test" (CI; testler, fixture'lar ve araçlar dahil)
ARG GO_IMAGE=golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${GO_IMAGE} AS go_build
WORKDIR /src
COPY cross_validate.go .
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -buildvcs=false -o /go-probe cross_validate.go && go version > /go-version

FROM ${DEBIAN_IMAGE} AS base
# APT paket sürümleri sabittir; Debian yeni güvenlik sürümü yayınladığında eski sürüm aynalardan
# kalkabilir ve build bilinçli olarak başarısız olur (kontrollü güncelleme gerekir)
RUN printf "%s\n" "deb http://deb.debian.org/debian trixie-backports main" > /etc/apt/sources.list.d/qa-backports.list && apt-get update && apt-get install -y --no-install-recommends \
      libc6=2.41-12+deb13u6 libc-bin=2.41-12+deb13u6 libzstd1=1.5.7+dfsg-1+deb13u1 login.defs=1:4.17.4-2+deb13u1 passwd=1:4.17.4-2+deb13u1 \
      python3=3.13.5-1 python3.13=3.13.5-2+deb13u5 libpython3.13-stdlib=3.13.5-2+deb13u5 \
      python3-venv=3.13.5-1 python3-pip-whl=25.1.1+dfsg-1 \
      openssl=3.5.10-1~deb13u1 libssl3t64=3.5.10-1~deb13u1 \
      openssh-client=1:10.6p2-1~bpo13+1 openssh-common=1:10.6p2-1~bpo13+1 ca-certificates=20250419+deb13u1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock /opt/qa-build/requirements.lock
# Bütün Python bağımlılıkları (transitif dahil) hash ile doğrulanır. Zaman damgalı bytecode silinir ve
# kaynak hash'ine dayalı (unchecked-hash) deterministik bytecode üretilir (bkz. docs/reproducible-builds.md)
RUN python3 -m venv /opt/qa && /opt/qa/bin/pip install --no-cache-dir --no-compile --require-hashes --no-deps -r /opt/qa-build/requirements.lock \
    && /opt/qa/bin/pip check \
    && find /opt/qa -name __pycache__ -prune -exec rm -rf {} + \
    && /opt/qa/bin/python -m compileall -q -j 1 --invalidation-mode unchecked-hash /opt/qa/lib
ENV PATH="/opt/qa/bin:$PATH" PYTHONUNBUFFERED=1
COPY --from=go_build /go-probe /usr/local/bin/go-probe
COPY --from=go_build /go-version /opt/qa-build/go-version

# Kaynak ayrıştırma: runtime yalnızca açık allowlist'teki dosyaları alır. Build context'in özeti
# (source_tree_sha256) manifest'e yazılır; release script'i bunu git archive özeti ile karşılaştırır.
FROM base AS source
COPY . /src
RUN python3 /src/tools/source_digest.py /src > /source-digest
RUN set -eu; mkdir -p /runtime/scans; cd /src; \
    cp -a manage.py assessment.py boundedproc.py cross_validation.py evidence_bundle.py evidence_errors.py \
          fire_drill.py key_lifecycle.py key_lifecycle_drill.py lab_pipeline.py netpolicy.py pq_signing.py \
          egress_client.py probe_ipc.py scanner.py scanner_v01.py sni.py sshkeys.py strict_json.py validation_lab.py wire_validation.py \
          wire_verify.py LICENSE NOTICE THIRD_PARTY_NOTICES.md quantumweb templates /runtime/; \
    mkdir -p /runtime/quantumagility; cp quantumagility/__init__.py quantumagility/cbom.py quantumagility/fleet_cbom.py quantumagility/readiness_policy.py quantumagility/monitoring.py /runtime/quantumagility/; \
    cp -a scans/. /runtime/scans/; \
    rm -f /runtime/scans/test_*.py /runtime/scans/tests.py /runtime/scans/testing.py; \
    find /runtime -name __pycache__ -prune -exec rm -rf {} +

FROM base AS manifest
ARG SOURCE_COMMIT=unknown
ARG GO_IMAGE
ARG DEBIAN_IMAGE
COPY tools/build_manifest.py /opt/qa-build/build_manifest.py
COPY --from=source /source-digest /opt/qa-build/source-digest
RUN SOURCE_COMMIT="$SOURCE_COMMIT" GO_IMAGE="$GO_IMAGE" DEBIAN_IMAGE="$DEBIAN_IMAGE" \
      python3 /opt/qa-build/build_manifest.py runtime /opt/qa-build/requirements.lock /opt/qa-build/go-version /opt/qa-build/runtime.json && \
    SOURCE_COMMIT="$SOURCE_COMMIT" GO_IMAGE="$GO_IMAGE" DEBIAN_IMAGE="$DEBIAN_IMAGE" \
      python3 /opt/qa-build/build_manifest.py test /opt/qa-build/requirements.lock /opt/qa-build/go-version /opt/qa-build/test.json

FROM base AS test
COPY --from=source --chown=65534:65534 /src /app
COPY --from=manifest /opt/qa-build/test.json /app/BUILD-MANIFEST.json
RUN mkdir -p /app/staticfiles && chown -R 65534:65534 /app/staticfiles
USER 65534:65534

FROM base AS runtime
# Runtime does not install Python packages; retain pip only in the test stage.
RUN /opt/qa/bin/python -m pip uninstall -y pip && apt-get purge -y python3-pip-whl python3-setuptools-whl && rm -rf /var/lib/apt/lists/*
# Gunicorn hiçbir eşi forwarder saymaz: varsayılan (127.0.0.1,::1) loopback'ten gelen X-Forwarded-Proto ile
# wsgi.url_scheme'i https yapar ve Django başlık yokken buna döner. Proxy güveni yalnızca Django'daki
# TrustedProxyHeaders + QA_TRUSTED_PROXY_IPS ile verilir (docs/trusted-proxy-security.md).
ENV FORWARDED_ALLOW_IPS=""
# Kaynak kod ve manifest root'a aittir; uygulama kullanıcısı (65534) bunları değiştiremez
COPY --from=source /runtime /app
COPY --from=manifest /opt/qa-build/runtime.json /app/BUILD-MANIFEST.json
# Statik dosyalar build sırasında toplanır ve uygulama kodu için deterministik bytecode üretilir;
# böylece çalışma anında /app altında yazılabilir bir yol gerekmez (yazılabilir tek yol: /tmp)
RUN DJANGO_SECRET_KEY=build-only POSTGRES_PASSWORD=build-only QA_BROKER_URL=memory:// \
      python manage.py collectstatic --noinput -v 0 \
    && touch /app/staticfiles/.prebuilt \
    && python -m compileall -q -j 1 --invalidation-mode unchecked-hash /app \
    && chown -R root:root /app && chmod -R u=rwX,go=rX /app
USER 65534:65534
