#!/usr/bin/env python3
"""Broker (Redis) kimlikleri: ACL kuralları ve self-host secret dosyalarının üretimi.

İki ayrı Redis örneği vardır; her biri tek bir Celery kuyruğu taşır:
  redis          → `celery`  (lab işleri)     kullanıcılar: qa-web (üretici), qa-lab-worker (tüketici)
  redis-scanner  → `scanner` (remote tarama)  kullanıcılar: qa-web (üretici), qa-scanner-worker (tüketici)

Kombu'nun Redis transport'u `unacked*` defter anahtarlarını aynı veritabanındaki bütün kuyruklar için
paylaşır ve Redis ACL'leri veritabanı numarasıyla kısıtlanamaz; bu yüzden kuyruklar ayrı örneklerdedir.
Komut listeleri pinlenmiş kombu 5.7 / redis-py 8.2 ile MONITOR ve ACL LOG üzerinden ölçülmüştür
(docs/celery-redis-security.md); `default` kullanıcı kapalıdır.

Parolalar yalnızca bu script'in yazdığı dosyalarda bulunur: ACL dosyalarında SHA-256 özeti, broker URL
dosyalarında düz metin. Hiçbiri komut satırına, ortam değişkenine, image'a veya repoya girmez.

Kullanım: python3 tools/redis_secrets.py [--verify] <secrets-dizini>   (üretim mevcut dosyaların üzerine yazmaz)
"""
import hashlib
import os
import re
import secrets
import stat
import sys

INSTANCES = {"redis": "celery", "redis-scanner": "scanner"}
ACL_FILES = {"redis": "redis-lab.acl", "redis-scanner": "redis-scanner.acl"}
# (örnek, kullanıcı) → URL dosyası; servisler bunları compose secret olarak alır
URL_FILES = {("redis", "qa-web"): "broker-lab-web.url", ("redis", "qa-lab-worker"): "broker-lab-worker.url",
             ("redis-scanner", "qa-web"): "broker-scanner-web.url",
             ("redis-scanner", "qa-scanner-worker"): "broker-scanner-worker.url"}
CONSUMERS = {"redis": "qa-lab-worker", "redis-scanner": "qa-scanner-worker"}

# Bağlantı kurulumu: redis-py 8 `HELLO 3 AUTH ...` ve `CLIENT SETINFO` gönderir; kombu PING ve MULTI/EXEC kullanır
CONNECTION = ("+ping", "+hello", "+client|setinfo", "+multi", "+exec", "+discard")
# Üretici: kuyruk bildirimi (binding SADD, öncelik kuyruklarının LLEN'i) ve LPUSH
PRODUCER = ("+llen", "+lpush", "+sadd")
# Tüketici: BRPOP, unacked defteri (hash + sorted set + mutex), mutex bırakma Lua betiği, restore için
# WATCH/MULTI/EXEC + LPUSH (kanal kapanınca ack edilmemiş mesaj kuyruğa döner)
# (unacked_mutex bırakma betiği GET + DEL çağırır; betik içindeki komutlar da ACL'e tabidir)
CONSUMER = ("+brpop", "+rpop", "+rpush", "+smembers", "+llen", "+lpush", "+sadd", "+hset", "+hget", "+hlen", "+hdel", "+zadd", "+zrem", "+zrange",
            "+set", "+get", "+del", "+watch", "+unwatch", "+evalsha", "+script|load")


def keys(queue, consumer):
    # Öncelik kuyrukları `<kuyruk>\x06\x16<n>` adını taşır; desen kuyruk adıyla başlayan anahtarlarla sınırlıdır
    pats = [f"~{queue}*", f"~_kombu.binding.{queue}", f"~_kombu.binding_permanent.{queue}"]
    if consumer:
        pats += ["~unacked", "~unacked_index", "~unacked_mutex"]
    return pats


def user_rule(name, password_sha256, queue, consumer):
    perms = CONNECTION + (CONSUMER if consumer else PRODUCER)
    # resetchannels: pub/sub yok (remote control, gossip, olaylar kapalı); -@all ardından açık izin listesi
    return " ".join(["user", name, "on", f"#{password_sha256}", "resetkeys", "resetchannels", "-@all",
                     *perms, *keys(queue, consumer)])


# AOF yeniden yürütmesi (rehearsal bulgusu, Redis 7.4.8): sunucu açılışta AOF'taki MULTI/EXEC bloklarını
# `default` kullanıcının izinleriyle denetler. Default `-@all` iken bu bloklar "ACLs rules changed ..." ile
# reddedilir ve içindeki yazmalar (kombu unacked defteri, geri yüklenen mesajlar) yeniden başlatmada
# sessizce kaybolur. Default kullanıcı `off` kalır (parola/nopass yok: kimse onunla kimlik doğrulayamaz,
# yeni bağlantılar kimliksiz başlar ve AUTH dışında her komut NOAUTH alır); yalnızca uygulama
# kullanıcılarının AOF'a yazılan (replike edilen) komutlarına ve anahtarlarına izin verilir. Okuma, bağlantı
# ve betik komutları yoktur. BRPOP/RPOP AOF'a RPOP, SET PX ise SET PXAT, süresi dolan anahtar DEL olarak yazılır.
AOF_REPLAY = ("+select", "+multi", "+exec", "+lpush", "+rpush", "+rpop", "+sadd", "+hset", "+hdel", "+zadd", "+zrem",
              "+set", "+del", "+pexpireat")


def default_rule(queue):
    return " ".join(["user", "default", "off", "resetkeys", "resetchannels", "-@all", *AOF_REPLAY,
                     *keys(queue, consumer=True)])


def acl_text(instance, hashes):
    """hashes: {kullanıcı: sha256-hex}. Dönüş: Redis ACL dosyası içeriği."""
    queue = INSTANCES[instance]
    lines = [default_rule(queue),
             user_rule("qa-web", hashes["qa-web"], queue, False),
             user_rule(CONSUMERS[instance], hashes[CONSUMERS[instance]], queue, True)]
    return "\n".join(lines) + "\n"


def broker_url(instance, user, password):
    return f"redis://{user}:{password}@{instance}:6379/0"


def generate(directory):
    """Eksik secret dosyalarını üretir. Bir örneğin dosyalarından biri varsa o örnek hiç değiştirilmez
    (yarım kalmış veya elle düzenlenmiş kimliklerin sessizce yenilenmesi önlenir)."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    info = os.lstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise SystemExit("secret directory must be owned by the operator and mode 0700")
    created = []
    for instance in INSTANCES:
        files = [ACL_FILES[instance]] + [f for (i, _), f in URL_FILES.items() if i == instance]
        present = [f for f in files if os.path.lexists(os.path.join(directory, f))]
        if present:
            if len(present) != len(files):
                raise SystemExit(f"{instance}: incomplete secrets in {directory}: {sorted(set(files) - set(present))}")
            for name in present:
                info = os.lstat(os.path.join(directory, name))
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o444:
                    raise SystemExit("unsafe existing secret file")
            continue
        passwords = {u: secrets.token_hex(32) for (i, u) in URL_FILES if i == instance}
        hashes = {u: hashlib.sha256(p.encode()).hexdigest() for u, p in passwords.items()}
        outputs = {ACL_FILES[instance]: acl_text(instance, hashes)}
        outputs.update({URL_FILES[(instance, u)]: broker_url(instance, u, p) + "\n" for u, p in passwords.items()})
        for name, content in outputs.items():
            # 0444: compose bu dosyaları container'a bind eder; okuyan container kullanıcıları (redis 999,
            # uygulama 65534/65531) host sahibinden farklıdır. Host tarafında erişimi 0700 dizin sınırlar.
            path = os.path.join(directory, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
                os.fchmod(f.fileno(), 0o444)
            created.append(name)
    return created


URL_RE = re.compile(r"redis://([a-z-]+):([0-9a-f]{64})@([a-z-]+):6379/0")


def read_verified_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o444):
            raise ValueError("unsafe secret file")
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError("oversized secret file")
        return data.decode("ascii")


def verify(directory):
    """Mevcut secret setini denetler: dosya güvenliği, URL'lerdeki kullanıcı/host ve ACL dosyasının bu
    sürümün kurallarıyla ve URL parolalarının SHA-256 özetleriyle birebir aynı olması. Sorun listesi
    döndürür; listede parola, özet veya URL bulunmaz."""
    problems = []
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        return [f"{directory}: missing"]
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        return ["secret directory must be owned by the operator and mode 0700"]
    seen_hashes = set()
    for instance in INSTANCES:
        hashes = {}
        for (inst, user), name in URL_FILES.items():
            if inst != instance:
                continue
            path = os.path.join(directory, name)
            try:
                value = read_verified_file(path, 4096).strip()
            except (OSError, ValueError):
                problems.append(f"{name}: unreadable")
                continue
            m = URL_RE.fullmatch(value)
            if not m or m.group(1) != user or m.group(3) != instance:
                problems.append(f"{name}: not a broker URL for user {user} on {instance}")
                continue
            hashes[user] = hashlib.sha256(m.group(2).encode()).hexdigest()
            if hashes[user] in seen_hashes:
                problems.append(f"{name}: credential reused across identities")
            seen_hashes.add(hashes[user])
        acl = ACL_FILES[instance]
        try:
            current = read_verified_file(os.path.join(directory, acl), 65536)
        except (OSError, ValueError):
            problems.append(f"{acl}: unreadable")
            continue
        if len(hashes) == 2 and current != acl_text(instance, hashes):
            problems.append(f"{acl}: does not match this version's rules and the URL passwords (regenerate this instance)")
    return problems


def main(argv):
    if len(argv) == 3 and argv[1] == "--verify":
        problems = verify(argv[2])
        for p in problems:
            print("FAIL:", p, file=sys.stderr)
        print("broker secrets: ok" if not problems else "broker secrets: invalid")
        return 1 if problems else 0
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    for name in generate(argv[1]):
        print(f"created {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
