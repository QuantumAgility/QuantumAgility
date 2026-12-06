"""Kernel seviyesinde egress uygulaması için saf (root gerektirmeyen) mantık.

İki bağımsız katman:
1. Host tablosu `inet quantumagility`: yalnızca drop içeren bir katman (deny-only overlay). Docker
   ve ufw iptables-legacy kullandığından bu tablodaki bir `accept` paketi onların kurallarından
   muaf tutmaz; tablo yalnızca ek kısıt koyar ve diğer projelerin trafiğine dokunmaz.
2. Probe ağ namespace'i tablosu `inet qa_netns`: `policy drop`. Probe'un katıldığı namespace'i
   CAP_NET_ADMIN'li ayrı bir container (probe-net) tutar ve her başlangıçta yükler. Host tablosu
   silinse veya yeniden yüklense de bu katman tek başına varsayılan reddi sürdürür.

Her iki katmanda kurulmuş (established) bağlantılar da her pakette tam `IPv4 . TCP port`
allow-list'inden geçer: element süresi dolduğunda veya silindiğinde trafik hemen durur.

Bu modül komut çalıştırmaz; yalnızca doğrular ve nft metni üretir. Metne giren her değer
ipaddress / int üzerinden yeniden biçimlendirilir (enjeksiyon yüzeyi yoktur).
"""
import ipaddress
import re

POLICY_SCHEMA = "qa-egress-policy-1"
APPROVALS_SCHEMA = "qa-egress-approvals-1"
REQUEST_SCHEMA = "qa-egress-request-1"
ACK_SCHEMA = "qa-egress-ack-1"

HOST_TABLE = "quantumagility"
NETNS_TABLE = "qa_netns"
SET_NAME = "allow"
SCAN_BRIDGE = "qa-scan0"
BACKEND_BRIDGE = "qa-backend0"
FRONTEND_BRIDGE = "qa-front0"

MAX_ELEMENTS = 256
MAX_JOB_TTL = 180
MAX_APPROVAL_DAYS = 30
MAX_POLICY_BYTES = 65536
MAX_APPROVALS_BYTES = 262144
MAX_REQUEST_BYTES = 1024
REQUEST_MAX_AGE = 60
REQUEST_MAX_SKEW = 5

# Hiçbir onayla açılamayan aralıklar (yetki verilse bile önce bu liste reddeder)
NEVER_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "168.63.129.16/32"))
RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
IFNAME = re.compile(r"[A-Za-z0-9._-]{1,15}")
REFERENCE = re.compile(r"[A-Za-z0-9._:/-]{1,64}")
NONCE = re.compile(r"[0-9a-f]{32}")


class EgressError(ValueError):
    """Sabit bir neden koduyla reddedilen girdi; kod dışa (ack) yazılabilir."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _keys(doc, required, optional=(), what="document"):
    if not isinstance(doc, dict):
        raise EgressError("invalid_schema", f"{what} must be an object")
    missing = set(required) - set(doc)
    unknown = set(doc) - set(required) - set(optional)
    if missing or unknown:
        raise EgressError("invalid_schema", f"{what} fields missing={sorted(missing)} unknown={sorted(unknown)}")


def _int(value, low, high, what):
    if type(value) is not int or not low <= value <= high:
        raise EgressError("invalid_schema", f"{what} must be an integer in [{low}, {high}]")
    return value


def canonical_ipv4(value, what="address"):
    """Yalnızca kanonik noktalı IPv4 kabul edilir (baştaki sıfır, IPv6, ad yok)."""
    if type(value) is not str:
        raise EgressError("invalid_target", f"{what} must be a string")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise EgressError("invalid_target", f"{what} is not an IPv4 address") from None
    if str(ip) != value:
        raise EgressError("invalid_target", f"{what} is not canonical")
    return ip


def _network(value, what):
    if type(value) is not str:
        raise EgressError("invalid_schema", f"{what} must be a string")
    try:
        net = ipaddress.IPv4Network(value)
    except ValueError:
        raise EgressError("invalid_schema", f"{what} is not a canonical IPv4 network") from None
    if str(net) != value:
        raise EgressError("invalid_schema", f"{what} is not canonical")
    return net


class EgressPolicy:
    def __init__(self, doc):
        _keys(doc, ("schema", "scan_subnet", "probe_ip", "backend_subnet", "frontend_subnet", "uplink_interfaces",
                    "protected_networks", "private_target_networks", "job_ttl_seconds", "max_approval_days"),
              ("comment",), "egress policy")
        if doc["schema"] != POLICY_SCHEMA:
            raise EgressError("invalid_schema", "unexpected egress policy schema")
        self.scan_subnet = _network(doc["scan_subnet"], "scan_subnet")
        self.backend_subnet = _network(doc["backend_subnet"], "backend_subnet")
        self.frontend_subnet = _network(doc["frontend_subnet"], "frontend_subnet")
        subnets = (self.scan_subnet, self.backend_subnet, self.frontend_subnet)
        for net in subnets:
            if not any(net.subnet_of(block) for block in RFC1918):
                raise EgressError("invalid_schema", "QA subnets must be inside RFC 1918")
        for i, a in enumerate(subnets):
            for b in subnets[i + 1:]:
                if a.overlaps(b):
                    raise EgressError("invalid_schema", "QA subnets overlap")
        self.probe_ip = canonical_ipv4(doc["probe_ip"], "probe_ip")
        if self.probe_ip not in self.scan_subnet or self.probe_ip in (self.scan_subnet.network_address, self.scan_subnet.broadcast_address):
            raise EgressError("invalid_schema", "probe_ip must be a host address of scan_subnet")
        uplinks = doc["uplink_interfaces"]
        if not isinstance(uplinks, list) or not 1 <= len(uplinks) <= 8 or not all(type(i) is str and IFNAME.fullmatch(i) for i in uplinks):
            raise EgressError("invalid_schema", "uplink_interfaces must list 1-8 interface names")
        self.uplinks = frozenset(uplinks)
        self.protected = []
        if not isinstance(doc["protected_networks"], list) or len(doc["protected_networks"]) > 256:
            raise EgressError("invalid_schema", "protected_networks must be a list (max 256)")
        for item in doc["protected_networks"]:
            _keys(item, ("network", "label"), (), "protected_networks entry")
            if type(item["label"]) is not str or not 1 <= len(item["label"].strip()) <= 80:
                raise EgressError("invalid_schema", "protected_networks label")
            self.protected.append(_network(item["network"], "protected network"))
        private = doc["private_target_networks"]
        if not isinstance(private, list) or len(private) > 32:
            raise EgressError("invalid_schema", "private_target_networks must be a list (max 32)")
        self.private_targets = tuple(_network(n, "private target network") for n in private)
        for net in self.private_targets:
            if not any(net.subnet_of(block) for block in RFC1918):
                raise EgressError("invalid_schema", "private_target_networks must be inside RFC 1918")
            if any(net.overlaps(s) for s in subnets):
                raise EgressError("invalid_schema", "private_target_networks overlap QA subnets")
        self.job_ttl = _int(doc["job_ttl_seconds"], 30, MAX_JOB_TTL, "job_ttl_seconds")
        self.max_approval_days = _int(doc["max_approval_days"], 1, MAX_APPROVAL_DAYS, "max_approval_days")


class HostState:
    """Helper'ın host'tan okuduğu anlık durum (adresler, route'lar, Docker subnet'leri)."""

    def __init__(self, addresses, interface_networks, docker_subnets, route_lookup, gateways=()):
        # addresses: host'un kendi IPv4 adresleri; interface_networks: {ifname: [networks]}
        # route_lookup: ip -> (route type, output device); gateways: route tablolarındaki gateway'ler
        self.addresses = frozenset(addresses)
        self.gateways = frozenset(gateways)
        self.interface_networks = interface_networks
        self.docker_subnets = tuple(docker_subnets)
        self.route_lookup = route_lookup


def validate_target(ip_text, port, policy, host):
    """Kernel allow-list'e girecek tek bir hedefi doğrular; (IPv4Address, port) döndürür."""
    ip = canonical_ipv4(ip_text, "target")
    if isinstance(port, bool) or type(port) is not int or not 1 <= port <= 65535:
        raise EgressError("invalid_target", "port must be 1-65535")
    if any(ip in net for net in NEVER_V4):
        raise EgressError("never_range")
    if any(ip in net for net in policy.protected):
        raise EgressError("protected_network")
    if any(ip in net for net in (policy.scan_subnet, policy.backend_subnet, policy.frontend_subnet)):
        raise EgressError("qa_subnet")
    if ip in host.addresses:
        raise EgressError("host_address")
    if ip in host.gateways:
        raise EgressError("gateway_address")
    if any(ip in net for net in host.docker_subnets):
        raise EgressError("docker_subnet")
    rfc1918 = any(ip in net for net in RFC1918)
    if rfc1918 and not any(ip in net for net in policy.private_targets):
        raise EgressError("private_not_allowed")
    for ifname, nets in host.interface_networks.items():
        if any(ip in net for net in nets):
            # Bağlı (on-link) bir ağdaki hedef yalnızca uplink üzerindeki ve politikada izinli private ağda olabilir
            if ifname not in policy.uplinks or not rfc1918:
                raise EgressError("local_network")
            if any(ip in (n.network_address, n.broadcast_address) for n in nets if ip in n):
                raise EgressError("local_network")
    route_type, device = host.route_lookup(ip)
    if route_type != "unicast" or device not in policy.uplinks:
        raise EgressError("route_not_uplink")
    return ip, port


# --- nft metni -----------------------------------------------------------------------------

def _set_block(indent="  "):
    return (f"{indent}set {SET_NAME} {{\n{indent}  type ipv4_addr . inet_service\n{indent}  flags timeout\n"
            f"{indent}  size {MAX_ELEMENTS}\n{indent}}}\n")


def _never_set(policy, indent="  "):
    nets = sorted({str(n) for n in (*NEVER_V4, *policy.protected)}, key=lambda s: ipaddress.ip_network(s))
    return (f"{indent}set never_v4 {{\n{indent}  type ipv4_addr\n{indent}  flags interval\n"
            f"{indent}  elements = {{ {', '.join(nets)} }}\n{indent}}}\n")


def render_host_table(policy):
    """Host tablosu: yalnızca QA bridge'lerine ait trafiği kısıtlar, diğer projeleri `return` ile geçirir.

    Sıralama: IPv6/protokol → beklenmeyen DNAT → kaynak adres → asla-açılmaz liste → allow-list
    (DNAT öncesi ve sonrası hedef). Kurulmuş bağlantılar için ayrıcalık yoktur.
    """
    scan, backend, probe = SCAN_BRIDGE, BACKEND_BRIDGE, str(policy.probe_ip)
    return (
        f"table inet {HOST_TABLE} {{\n"
        + _set_block() + _never_set(policy) +
        "  chain input {\n"
        "    type filter hook input priority filter - 10; policy accept;\n"
        f"    iifname {{ \"{scan}\", \"{backend}\" }} counter drop comment \"QA containers never reach the host\"\n"
        "  }\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter - 10; policy accept;\n"
        f"    iifname \"{scan}\" jump scan_out\n"
        f"    oifname \"{scan}\" jump scan_in\n"
        f"    iifname \"{backend}\" oifname != \"{backend}\" counter drop comment \"backend has no egress\"\n"
        f"    oifname \"{backend}\" iifname != \"{backend}\" counter drop comment \"nothing routes into backend\"\n"
        "  }\n"
        "  chain scan_out {\n"
        "    meta nfproto != ipv4 counter drop\n"
        "    meta l4proto != tcp counter drop\n"
        "    ct status dnat counter drop comment \"unexpected DNAT\"\n"
        f"    ip saddr != {probe} counter drop comment \"only the probe address\"\n"
        "    ip daddr @never_v4 counter drop\n"
        "    ct original ip daddr @never_v4 counter drop\n"
        f"    ip daddr . tcp dport != @{SET_NAME} counter drop comment \"default deny\"\n"
        f"    ct original ip daddr . ct original proto-dst != @{SET_NAME} counter drop\n"
        "  }\n"
        "  chain scan_in {\n"
        "    meta nfproto != ipv4 counter drop\n"
        "    meta l4proto != tcp counter drop\n"
        "    ct direction != reply counter drop comment \"nothing opens connections to the probe\"\n"
        f"    ip daddr != {probe} counter drop\n"
        "    ip saddr @never_v4 counter drop\n"
        f"    ip saddr . tcp sport != @{SET_NAME} counter drop comment \"replies only while authorized\"\n"
        "  }\n"
        "}\n")


def render_netns_table():
    """Probe namespace'i: policy drop. Loopback dahil her şey reddedilir (Docker gömülü DNS 127.0.0.11 de)."""
    return (
        f"table inet {NETNS_TABLE} {{\n"
        + _set_block() +
        "  chain output {\n"
        "    type filter hook output priority filter; policy drop;\n"
        f"    meta nfproto ipv4 meta l4proto tcp ip daddr . tcp dport @{SET_NAME} accept\n"
        "    counter comment \"default deny (incl. loopback and embedded DNS)\"\n"
        "  }\n"
        "  chain input {\n"
        "    type filter hook input priority filter; policy drop;\n"
        f"    meta nfproto ipv4 meta l4proto tcp ct direction reply ip saddr . tcp sport @{SET_NAME} accept\n"
        "    counter\n"
        "  }\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy drop;\n"
        "  }\n"
        "}\n")


def render_create(table_text, family_table):
    """Tabloyu tek bir atomik transaction'da (yeniden) oluşturur: önce boş tanım + silme, sonra tam tanım.
    `flush ruleset` kullanılmaz; yalnızca bu tablo etkilenir."""
    return f"table {family_table} {{}}\ndelete table {family_table}\n{table_text}"


def render_elements(family_table, elements, *, delete=False):
    """elements: [(IPv4Address, port, timeout_seconds)]; tek transaction."""
    if not elements:
        return ""
    if len(elements) > MAX_ELEMENTS:
        raise EgressError("too_many_elements")
    parts = []
    for ip, port, timeout in elements:
        ip = ipaddress.IPv4Address(str(ip))
        if isinstance(port, bool) or type(port) is not int or not 1 <= port <= 65535:
            raise EgressError("invalid_target", "port")
        if delete:
            parts.append(f"{ip} . {port}")
        else:
            if type(timeout) is not int or not 1 <= timeout <= MAX_JOB_TTL:
                raise EgressError("invalid_target", "timeout")
            parts.append(f"{ip} . {port} timeout {timeout}s")
    verb = "delete" if delete else "add"
    return f"{verb} element {family_table} {SET_NAME} {{ {', '.join(parts)} }}\n"
