"""Kanıt, manifest ve anahtar kayıtları için katı JSON okuyucu.

Standart json.loads, tekrarlanan anahtarlarda sessizce sonuncuyu alır, NaN/Infinity
kabul eder ve bayt girdide UTF-16/32 kodlamasını otomatik algılar. Bu davranışlar,
aynı belgenin farklı doğrulayıcılarda farklı yorumlanmasına (parser differential)
yol açabilir. Bu modül bu durumların hepsini reddeder.
"""
import json

__all__ = ["StrictJSONError", "strict_loads"]


class StrictJSONError(ValueError):
    """Belge, katı JSON kurallarını ihlal ediyor."""


def _reject_duplicates(pairs):
    # İç içe nesneler de bu kancadan geçer; böylece her seviyede kontrol yapılır
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise StrictJSONError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(name):
    # NaN, Infinity ve -Infinity RFC 8259 JSON'u değildir
    raise StrictJSONError(f"non-standard JSON constant: {name}")


def strict_loads(data):
    """Katı JSON çözümleme; tekrarlanan anahtarları, NaN/Infinity'yi ve UTF-8 dışı baytları reddeder."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data)
        # UTF-8 BOM ve diğer kodlamalar reddedilir; tek kabul edilen kodlama UTF-8
        if data.startswith(b"\xef\xbb\xbf"):
            raise StrictJSONError("UTF-8 BOM is not allowed")
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("document is not valid UTF-8") from exc
    elif not isinstance(data, str):
        raise TypeError("strict_loads expects str or bytes")
    return json.loads(data, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
