FROM golang:1.25-bookworm AS go_build
WORKDIR /src
COPY cross_validate.go .
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o /go-probe cross_validate.go
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv openssl openssh-client ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN python3 -m venv /opt/qa && /opt/qa/bin/pip install --no-cache-dir -r requirements.txt
ENV PATH="/opt/qa/bin:$PATH" PYTHONUNBUFFERED=1
# TODO(v0.18.3): CI test image ile runtime image ayrılmalı; tests/ ve tests/fixtures/ (kamuya açık test
# anahtarlarından üretilmiş bundle'lar) runtime image'a girmemeli. Şimdilik CI aynı image'ı kullanıyor.
COPY --chown=65534:65534 . /app
RUN mkdir -p /app/staticfiles && chown -R 65534:65534 /app/staticfiles
COPY --from=go_build /go-probe /usr/local/bin/go-probe
USER 65534:65534
