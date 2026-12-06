"""Broker URL'lerinin okunması. Production'da URL (parola içerir) yalnızca bir secret dosyasından gelir:
`<AD>_FILE` ortam değişkeni dosya yolunu taşır; parola ortamda, komut satırında veya logda görünmez.
`<AD>` ortam değişkeni yalnızca build, CI ve yerel geliştirme içindir (ör. `memory://`)."""
import os
import stat

MAX_URL_BYTES = 4096


class BrokerConfigError(RuntimeError):
    pass


def read_url(name, environ=None):
    """`<name>_FILE` varsa dosyadan, yoksa `<name>` değişkeninden okur; ikisi de yoksa None.
    İkisi birlikte verilirse hata (hangisinin geçerli olduğu belirsiz kalmasın)."""
    env = os.environ if environ is None else environ
    path, direct = env.get(f"{name}_FILE"), env.get(name)
    if path and direct:
        raise BrokerConfigError(f"set either {name} or {name}_FILE, not both")
    if not path:
        return direct or None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise BrokerConfigError(f"{name}_FILE unreadable ({type(exc).__name__})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BrokerConfigError(f"{name}_FILE is not a regular file")
        data = os.read(fd, MAX_URL_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_URL_BYTES:
        raise BrokerConfigError(f"{name}_FILE too large")
    try:
        value = data.decode("ascii").strip()
    except UnicodeDecodeError:
        raise BrokerConfigError(f"{name}_FILE is not ASCII") from None
    # Hata iletileri URL'yi (parolayı) asla içermez
    if not value or any(c.isspace() for c in value) or not value.startswith(("redis://", "rediss://")):
        raise BrokerConfigError(f"{name}_FILE does not contain a single redis URL")
    return value


def lab_broker(environ=None):
    """Uygulamanın Celery broker'ı. `QA_BROKER_DISABLED=1` (yalnızca init: migrate/register) hiçbir
    kimlik almadan çalışır; bu süreç görev yayınlamaz."""
    env = os.environ if environ is None else environ
    url = read_url("QA_BROKER_URL", env)
    if env.get("QA_BROKER_DISABLED") == "1":
        if url:
            raise BrokerConfigError("QA_BROKER_DISABLED=1 with a broker URL")
        return "memory://"
    if not url:
        raise BrokerConfigError("QA_BROKER_URL_FILE (or QA_BROKER_URL for development) is required")
    return url
