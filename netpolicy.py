"""Active scanner hedef adres politikası (Django'dan bağımsız).

Güvenlik sınırları:
- Managed (yönetilen) tarama: web uygulaması -> authorization -> scanner worker. Bu yolda bu
  politika zorunludur; politika yapılandırması eksik veya geçersizse tarama yapılmaz (fail-closed).
- Standalone CLI: scanner.py'yi kendi yetkisiyle çalıştıran operatör. --network-policy
  verilmezse politika uygulanmaz ve rapor "standalone" olarak işaretlenir.

Karar sırası (önce yasaklar, en son is_global):
 1. Yalnızca IPv4 (IPv6 ve IPv4-mapped IPv6 desteklenmez).
 2. Korunan ağlar: platformun Docker subnet'leri, yönetim ağları ve bulut metadata uç noktaları.
    Hiçbir private izinle açılamaz.
 3. Özel amaçlı adres blokları (RFC 6890 ve ilgili RFC'ler): this-network, loopback, link-local,
    CGNAT, IETF protocol assignments, dokümantasyon, benchmarking, 6to4 relay, multicast,
    reserved, broadcast. Her durumda reddedilir.
 4. RFC 1918 private: yalnızca authorization üzerinde açık private onayı varsa VE adres
    yapılandırmada izin verilen private ağlardan birindeyse kabul edilir.
 5. Geri kalan adres ip.is_global olmalıdır; değilse reddedilir.
"""
import hashlib
import ipaddress
import os
from dataclasses import dataclass

__all__ = ["policy_record", "NetworkPolicyError", "TargetDenied", "NetworkPolicy", "Decision", "load_policy", "policy_from_env",
           "classify", "check_target", "SPECIAL_PURPOSE", "RFC1918", "BUILTIN_PROTECTED", "ENV_VAR"]

ENV_VAR = "QA_NETWORK_POLICY"
SCHEMA = "qa-network-policy-1"
MAX_POLICY_BYTES = 64 * 1024

RFC1918 = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

# (ağ, kategori) — sıralama yalnızca raporlama içindir; hepsi reddedilir
SPECIAL_PURPOSE = tuple((ipaddress.IPv4Network(net), name) for net, name in (
    ("0.0.0.0/8", "this_network"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link_local"),
    ("100.64.0.0/10", "cgnat_shared"),
    ("192.0.0.0/24", "ietf_protocol_assignments"),
    ("192.0.2.0/24", "documentation"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("198.18.0.0/15", "benchmarking"),
    ("192.88.99.0/24", "deprecated_6to4_relay"),
    ("224.0.0.0/4", "multicast"),
    ("255.255.255.255/32", "broadcast"),
    ("240.0.0.0/4", "reserved"),
))

# Yapılandırmadan bağımsız olarak her zaman korunan uç noktalar.
# Not: Azure WireServer (168.63.129.16) global bir adrestir; is_global onu yakalamaz.
BUILTIN_PROTECTED = tuple((ipaddress.IPv4Network(net), name) for net, name in (
    ("169.254.169.254/32", "cloud_metadata"),
    ("169.254.170.2/32", "ecs_task_metadata"),
    ("100.100.100.200/32", "alibaba_metadata"),
    ("168.63.129.16/32", "azure_wireserver"),
))


class NetworkPolicyError(RuntimeError):
    """Politika yapılandırması eksik veya geçersiz; managed tarama yapılamaz."""


class TargetDenied(ValueError):
    """Hedef adres politika tarafından reddedildi."""

    def __init__(self, category, message):
        super().__init__(message)
        self.category = category


@dataclass(frozen=True)
class NetworkPolicy:
    protected: tuple          # ((IPv4Network, etiket), ...) yapılandırmadan gelen korunan ağlar
    private_allowed: tuple    # (IPv4Network, ...) private onayla taranabilecek RFC 1918 alt ağları
    source: str               # Politikanın okunduğu yer (rapor ve denetim için)
    sha256: str               # Politika dosyasının ham baytlarının SHA-256 özeti
    schema: str = SCHEMA


@dataclass(frozen=True)
class Decision:
    address: ipaddress.IPv4Address
    category: str             # "global" veya "private"
    requires_private_approval: bool


def _network(value, what):
    if not isinstance(value, str):
        raise NetworkPolicyError(f"{what} entries must be strings")
    try:
        # strict=True: host bitleri set edilmiş tanımlar (ör. 10.0.0.1/8) yazım hatası sayılır
        return ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise NetworkPolicyError(f"invalid {what} entry: {value!r}") from exc


def parse_policy(document, source="<memory>", sha256=""):
    """JSON politika belgesini doğrular. Belirsiz veya eksik her durum NetworkPolicyError'dur."""
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise NetworkPolicyError(f"network policy must be an object with schema {SCHEMA}")
    unknown = set(document) - {"schema", "protected_networks", "private_networks", "comment"}
    if unknown:
        raise NetworkPolicyError(f"unknown network policy fields: {sorted(unknown)}")
    protected = document.get("protected_networks")
    # Platformun kendi Docker subnet'leri bilinmeden managed tarama güvenli değildir
    if not isinstance(protected, list) or not protected:
        raise NetworkPolicyError("protected_networks must list the platform's Docker and management subnets")
    parsed_protected = []
    for item in protected:
        if not isinstance(item, dict) or set(item) - {"network", "label"} or not isinstance(item.get("label"), str) or not item["label"].strip():
            raise NetworkPolicyError("protected_networks entries must be {network, label}")
        parsed_protected.append((_network(item.get("network"), "protected_networks"), item["label"].strip()))
    private = document.get("private_networks", [])
    if not isinstance(private, list):
        raise NetworkPolicyError("private_networks must be a list")
    parsed_private = []
    for value in private:
        net = _network(value, "private_networks")
        # Yalnızca RFC 1918 içindeki ağlara private izin verilebilir; CGNAT vb. asla
        if not any(net.subnet_of(block) for block in RFC1918):
            raise NetworkPolicyError(f"private_networks entry {value} is not inside RFC 1918")
        parsed_private.append(net)
    return NetworkPolicy(protected=tuple(parsed_protected), private_allowed=tuple(parsed_private), source=source, sha256=sha256)


def load_policy(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_POLICY_BYTES + 1)
    except OSError as exc:
        raise NetworkPolicyError(f"network policy file is not readable: {path}") from exc
    if len(data) > MAX_POLICY_BYTES:
        raise NetworkPolicyError("network policy file too large")
    # Döngüsel import'u önlemek için burada içe aktarılır
    from strict_json import strict_loads
    try:
        document = strict_loads(data)
    except ValueError as exc:
        raise NetworkPolicyError("network policy is not valid strict JSON") from exc
    return parse_policy(document, source=str(path), sha256=hashlib.sha256(data).hexdigest())


def policy_from_env(environ=None):
    """Managed tarama için politikayı ortamdan yükler; tanımlı değilse fail-closed."""
    environ = os.environ if environ is None else environ
    path = environ.get(ENV_VAR, "").strip()
    if not path:
        raise NetworkPolicyError(f"{ENV_VAR} is not set; managed scanning is disabled")
    return load_policy(path)


def _address(value):
    if isinstance(value, ipaddress.IPv4Address):
        return value
    if not isinstance(value, str):
        raise TargetDenied("invalid", "target must be an IPv4 address string")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise TargetDenied("invalid", "target is not an IP address") from exc
    if address.version != 4:
        raise TargetDenied("ipv6_unsupported", "only pinned IPv4 targets are supported")
    # "010.0.0.1" gibi belirsiz yazımlar ip_address tarafından zaten reddedilir; kanonik biçim zorunlu
    if str(address) != value:
        raise TargetDenied("invalid", "target must be written in canonical dotted-quad form")
    return address


def classify(value, policy):
    """Adresin kategorisini döndürür; yasaklı ise TargetDenied yükseltir. Private onayı kontrol edilmez."""
    if not isinstance(policy, NetworkPolicy):
        raise NetworkPolicyError("a validated network policy is required")
    address = _address(value)
    for net, label in BUILTIN_PROTECTED:
        if address in net:
            raise TargetDenied("protected", f"protected endpoint ({label})")
    for net, label in policy.protected:
        if address in net:
            raise TargetDenied("protected", f"protected platform network ({label})")
    for net, name in SPECIAL_PURPOSE:
        if address in net:
            raise TargetDenied(name, f"special-purpose address ({name})")
    if any(address in block for block in RFC1918):
        if not any(address in net for net in policy.private_allowed):
            raise TargetDenied("private_not_allowed", "private address is outside the configured private_networks")
        return Decision(address=address, category="private", requires_private_approval=True)
    # is_global yalnızca yasaklar elendikten sonra son kapı olarak kullanılır
    if not address.is_global:
        raise TargetDenied("non_global", "address is not global unicast")
    return Decision(address=address, category="global", requires_private_approval=False)


def check_target(value, port, policy, *, allow_private):
    """Managed tarama için son karar: adres, port ve private onayı birlikte kontrol edilir."""
    if not isinstance(allow_private, bool):
        raise TypeError("allow_private must be bool")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise TargetDenied("invalid_port", "port must be an integer between 1 and 65535")
    decision = classify(value, policy)
    if decision.requires_private_approval and not allow_private:
        raise TargetDenied("private_requires_approval", "private target requires an explicit private network approval")
    return decision



def policy_record(policy):
    """Execution evidence için politika kaydı.

    Yalnızca uygulama seviyesinde uygulanan kontrolü belgeler. Kernel/firewall seviyesinde
    bir uygulama bu kod tarafından doğrulanmadığı için doğrulanmış güvenlik iddiası yapılmaz.
    """
    return {
        "schema": policy.schema,
        "sha256": policy.sha256,
        "source": policy.source,
        "enforcement": "application",
        "kernel_enforcement": "not_verified",
    }
