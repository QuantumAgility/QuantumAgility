FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv openssl openssh-client ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN python3 -m venv /opt/qa && /opt/qa/bin/pip install --no-cache-dir -r requirements.txt
ENV PATH="/opt/qa/bin:$PATH" PYTHONUNBUFFERED=1
COPY --chown=65534:65534 . /app
RUN mkdir -p /app/staticfiles && chown -R 65534:65534 /app/staticfiles
USER 65534:65534
