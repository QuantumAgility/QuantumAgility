"""Çıktı boyutu ve süresi sınırlı, süreç grubu izole subprocess çalıştırma.

Garantiler:
- Alt süreç yeni bir oturum/süreç grubunda başlar (start_new_session). Zaman aşımı, çıktı
  taşması, reader hatası ve normal bitişte grubun tamamı SIGKILL ile sonlandırılır; böylece
  aynı gruptaki torun süreçler arkada kalmaz.
- stdin yazma, süreç bekleme ve reader'ların tamamlanması tek bir monotonic deadline'a tabidir.
- Reader thread'leri tamamlanmadan sonuç döndürülmez; reader hataları çağırana iletilir.
- Çıktı her zaman bayt olarak döner. Evidence JSON doğrudan bayt olarak strict_loads'a verilir;
  insan okuyacağı tanılama metni için diagnostic_text() kullanılır.

Sınırlama: setsid() ile kendi oturumunu açan bir torun süreç gruptan çıkar ve killpg ile
sonlandırılamaz. Bunu engellemek için cgroup tabanlı izolasyon gerekir (container sınırı).
"""
import os
import signal
import subprocess
import threading
import time

__all__ = ["OutputLimitExceeded", "ReaderError", "run_bounded", "minimal_env", "diagnostic_text"]


class OutputLimitExceeded(RuntimeError):
    """Alt süreç izin verilen çıktı boyutunu aştı; süreç grubu sonlandırıldı."""


class ReaderError(RuntimeError):
    """Çıktı okunurken hata oluştu; sonuç güvenilir değil."""


def minimal_env(extra=None):
    """Alt süreçler için gizli bilgi içermeyen ortam (parolalar, broker URL, secret key aktarılmaz)."""
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    if os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    env.update(extra or {})
    return env


def diagnostic_text(data):
    """Yalnızca insan okuyacağı tanılama çıktısı için: geçersiz UTF-8 yer tutucuyla değiştirilir.

    Döndürülen ikinci değer, girdinin geçerli UTF-8 olup olmadığını belirtir. Evidence JSON
    için kullanılmaz; orada bozuk bayt değiştirilmeden reddedilmelidir.
    """
    try:
        return data.decode("utf-8"), True
    except UnicodeDecodeError:
        return data.decode("utf-8", "replace"), False


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        process.kill()
    except ProcessLookupError:
        pass


def _wait_exit_without_reaping(pid, deadline):
    """Süreç bitene veya deadline dolana kadar bekler; süreci reap etmez."""
    delay = 0.002
    while True:
        try:
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return True
        except ChildProcessError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
        delay = min(delay * 2, 0.05)


class _Reader(threading.Thread):
    def __init__(self, stream, limit, on_overflow):
        super().__init__(daemon=True)
        self.stream, self.limit, self.on_overflow = stream, limit, on_overflow
        self.chunks, self.total, self.error, self.overflow = [], 0, None, False

    def run(self):
        try:
            while True:
                chunk = self.stream.read(65536)
                if not chunk:
                    break
                self.total += len(chunk)
                if self.total > self.limit:
                    self.overflow = True
                    self.on_overflow()
                    continue
                self.chunks.append(chunk)
        except Exception as exc:  # okuma hatası çağırana iletilir
            self.error = exc
            self.on_overflow()
        finally:
            try:
                self.stream.close()
            except OSError:
                pass


class _Writer(threading.Thread):
    def __init__(self, stream, data):
        super().__init__(daemon=True)
        self.stream, self.data, self.error = stream, data, None

    def run(self):
        try:
            self.stream.write(self.data)
        except BrokenPipeError:
            pass  # alt süreç girdiyi okumadan çıktı; çıkış kodu çağırana döner
        except Exception as exc:
            self.error = exc
        finally:
            try:
                self.stream.close()
            except OSError:
                pass


def run_bounded(args, *, timeout, max_bytes, input=None, env=None, cwd=None):
    """Süreci çalıştırır; stdout ve stderr bayt olarak döner ve her biri max_bytes ile sınırlıdır.

    Zaman aşımında subprocess.TimeoutExpired, taşmada OutputLimitExceeded, okuma/yazma hatasında
    ReaderError yükseltilir; her durumda süreç grubu sonlandırılmış olur.
    Çıkış kodu kontrolü çağırana aittir.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(args, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd,
                               start_new_session=True)
    overflowed = threading.Event()

    def stop():
        overflowed.set()
        _kill_group(process)

    readers = [_Reader(process.stdout, max_bytes, stop), _Reader(process.stderr, max_bytes, stop)]
    writer = None
    try:
        for reader in readers:
            reader.start()
        if input is not None:
            data = input.encode("utf-8") if isinstance(input, str) else bytes(input)
            writer = _Writer(process.stdin, data)
            writer.start()
        remaining = lambda: max(0.0, deadline - time.monotonic())
        # Süreç reap edilmeden (WNOWAIT) bitişi beklenir; grup PID'i hâlâ bize ait iken sonlandırılır.
        # Böylece killpg, PID yeniden kullanımı nedeniyle ilgisiz bir gruba ulaşamaz.
        if not _wait_exit_without_reaping(process.pid, deadline):
            _kill_group(process)
            process.wait()
            raise subprocess.TimeoutExpired(args, timeout)
        # Ana süreç bitti; aynı gruptaki artık torunlar boruyu açık tutmasın diye grup sonlandırılır
        _kill_group(process)
        returncode = process.wait()
        for thread in ([writer] if writer else []) + readers:
            thread.join(remaining())
            if thread.is_alive():
                _kill_group(process)
                raise subprocess.TimeoutExpired(args, timeout)
    except BaseException:
        _kill_group(process)
        raise
    if any(r.overflow for r in readers):
        raise OutputLimitExceeded(f"subprocess output exceeded {max_bytes} bytes")
    errors = [t.error for t in readers + ([writer] if writer else []) if t.error is not None]
    if errors:
        raise ReaderError("subprocess I/O failed") from errors[0]
    return subprocess.CompletedProcess(args, returncode, b"".join(readers[0].chunks), b"".join(readers[1].chunks))
