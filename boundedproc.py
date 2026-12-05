"""Çıktı boyutu ve süresi sınırlı subprocess çalıştırma.

subprocess.run(capture_output=True) çıktıyı sınırsız belleğe alır. Hedef sunucunun
etkileyebildiği çıktılarda (ssh -vv, openssl s_client) ve iç araçların JSON çıktısında
bu yardımcı kullanılır: sınır aşılırsa süreç öldürülür ve OutputLimitExceeded yükseltilir.
"""
import os
import subprocess
import threading

__all__ = ["OutputLimitExceeded", "run_bounded", "minimal_env"]


class OutputLimitExceeded(RuntimeError):
    """Alt süreç izin verilen çıktı boyutunu aştı; süreç sonlandırıldı."""


def minimal_env(extra=None):
    """Alt süreçler için gizli bilgi içermeyen ortam (parolalar, broker URL, secret key aktarılmaz)."""
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    if os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    env.update(extra or {})
    return env


def _drain(stream, sink, limit, exceeded, process):
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            exceeded.set()
            process.kill()
            # Kalan çıktı okunmadan bırakılır; boru kapanınca döngü biter
            continue
        sink.append(chunk)
    stream.close()


def run_bounded(args, *, timeout, max_bytes, input=None, env=None, cwd=None, text=True):
    """Süreci çalıştırır; stdout ve stderr'in her biri max_bytes ile sınırlıdır.

    Zaman aşımında süreç öldürülür ve subprocess.TimeoutExpired yükseltilir.
    Dönen nesne subprocess.CompletedProcess'tir; çıkış kodu kontrolü çağırana aittir.
    """
    if not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    process = subprocess.Popen(args, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd)
    exceeded = threading.Event()
    out, err = [], []
    readers = [threading.Thread(target=_drain, args=(process.stdout, out, max_bytes, exceeded, process), daemon=True),
               threading.Thread(target=_drain, args=(process.stderr, err, max_bytes, exceeded, process), daemon=True)]
    for reader in readers:
        reader.start()
    try:
        if input is not None:
            data = input.encode("utf-8") if isinstance(input, str) else input
            try:
                process.stdin.write(data)
            except BrokenPipeError:
                pass
            finally:
                process.stdin.close()
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        for reader in readers:
            reader.join(5)
        raise
    for reader in readers:
        reader.join(5)
    if exceeded.is_set():
        raise OutputLimitExceeded(f"subprocess output exceeded {max_bytes} bytes")
    stdout, stderr = b"".join(out), b"".join(err)
    if text:
        stdout, stderr = stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")
    return subprocess.CompletedProcess(args, returncode, stdout, stderr)
