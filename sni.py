"""TLS SNI (server_name) doğrulama ve normalizasyon.

RFC 6066 §3: HostName, sondaki nokta olmadan ASCII DNS adıdır ve IPv4/IPv6 literal olamaz.
Bu modül Django'dan bağımsızdır; scanner CLI ve web uygulaması aynı kuralı kullanır.

Kurallar:
- Boş değer veya None: SNI gönderilmez (scanner -noservername kullanır).
- Yalnızca ASCII harf, rakam, tire ve nokta (LDH). U-label (ör. "bücher.de") kabul edilmez;
  IDN için A-label ("xn--bcher-kva.de") verilmelidir.
- Toplam uzunluk en fazla 253, her etiket 1-63 karakter; boş etiket ve sondaki nokta yok.
- Etiket tire ile başlayamaz veya bitemez.
- "xn--" ile başlayan etiketler geçerli Punycode olmalıdır.
- IPv4/IPv6 literal ve son etiketi tamamen sayısal adlar (IP benzeri) reddedilir.
- Sonuç küçük harfe normalize edilir.
"""
import ipaddress
import re

__all__ = ["SNIError", "normalize_server_name", "MAX_NAME", "MAX_LABEL"]

MAX_NAME = 253
MAX_LABEL = 63
_LDH = re.compile(r"[a-z0-9-]+")


class SNIError(ValueError):
    """Geçersiz TLS server name."""


def _check_a_label(label):
    # Python'un yerleşik idna codec'i Punycode'u çözer; bozuk A-label UnicodeError verir.
    # Not: Bu IDNA 2003 tabanlıdır; IDNA 2008 bağlam kurallarının tamamı denetlenmez.
    try:
        decoded = label.encode("ascii").decode("idna")
    except UnicodeError as exc:
        raise SNIError("invalid IDNA A-label") from exc
    if decoded == label:
        raise SNIError("invalid IDNA A-label")


def normalize_server_name(value):
    """Geçerli SNI'ı küçük harfli olarak döndürür; boş değer için None döner."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise SNIError("server name must be a string")
    if len(value) > MAX_NAME:
        raise SNIError(f"server name exceeds {MAX_NAME} characters")
    # ASCII dışı karakterler (U-label, kontrol karakterleri) baştan reddedilir
    if not value.isascii():
        raise SNIError("server name must be ASCII; use an IDNA A-label")
    name = value.lower()
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise SNIError("server name must not be an IP literal")
    labels = name.split(".")
    for label in labels:
        if not label:
            raise SNIError("empty DNS label")
        if len(label) > MAX_LABEL:
            raise SNIError(f"DNS label exceeds {MAX_LABEL} characters")
        # fullmatch: '$' sondaki '\n' karakterini de eşlediği için kullanılmaz
        if not _LDH.fullmatch(label):
            raise SNIError("server name contains characters outside letters, digits and hyphen")
        if label.startswith("-") or label.endswith("-"):
            raise SNIError("DNS label must not start or end with a hyphen")
        if label.startswith("xn--"):
            _check_a_label(label)
    # Son etiketi tamamen sayısal olan adlar (ör. "10.0.0.256", "1.2.3") IP benzeridir
    if labels[-1].isdigit():
        raise SNIError("top-level label must not be all-numeric")
    return name
