"""Kanıt, manifest ve anahtar kayıtları için katı JSON okuyucu.

Standart json.loads, tekrarlanan anahtarlarda sessizce sonuncuyu alır, NaN/Infinity
kabul eder, 1e400 gibi taşan sayıları sonsuza çevirir, eşi olmayan UTF-16 surrogate
kaçışlarını kabul eder ve bayt girdide UTF-16/32 kodlamasını otomatik algılar. Bu
davranışlar aynı belgenin farklı doğrulayıcılarda farklı yorumlanmasına (parser
differential) yol açabilir. Bu modül bu durumların hepsini reddeder.
"""
import json
import math

__all__ = ["StrictJSONError", "strict_loads", "MAX_DEPTH", "MAX_INT_DIGITS"]

# Mevcut en derin kanıt belgesi yaklaşık 7 seviye; geniş bir güvenlik payı bırakılır
MAX_DEPTH = 64
# Kanıt belgelerindeki tamsayılar bayt sayısı ve sayaçlardır; 64 basamak fazlasıyla yeterli
MAX_INT_DIGITS = 64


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


def _parse_float(text):
    # 1e400 gibi değerler float'a çevrilince sonsuz olur; sessiz taşma reddedilir
    value = float(text)
    if not math.isfinite(value):
        raise StrictJSONError(f"non-finite JSON number: {text[:32]}")
    return value


def _parse_int(text):
    digits = len(text.lstrip("-"))
    if digits > MAX_INT_DIGITS:
        raise StrictJSONError(f"JSON integer exceeds {MAX_INT_DIGITS} digits")
    return int(text)


def _check_tree(root):
    """Derinlik sınırını ve geçersiz Unicode'u yinelemeli (recursion'sız) kontrol eder."""
    stack = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            if depth > MAX_DEPTH:
                raise StrictJSONError(f"JSON nesting exceeds {MAX_DEPTH} levels")
            for key, value in node.items():
                _check_string(key)
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            if depth > MAX_DEPTH:
                raise StrictJSONError(f"JSON nesting exceeds {MAX_DEPTH} levels")
            stack.extend((value, depth + 1) for value in node)
        elif isinstance(node, str):
            _check_string(node)


def _check_string(value):
    # Eşi olmayan surrogate (ör. "\ud800") UTF-8'e kodlanamaz; kanonik çıktıyı bozar
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StrictJSONError("JSON string contains a lone surrogate") from exc


def strict_loads(data):
    """Katı JSON çözümleme.

    Reddedilenler: tekrarlanan anahtarlar, NaN/Infinity, sonlu olmayan sayılar,
    MAX_INT_DIGITS'ten uzun tamsayılar, MAX_DEPTH'ten derin yapılar, eşi olmayan
    surrogate'ler, UTF-8 dışı baytlar, UTF-8 BOM.
    """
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
    try:
        result = json.loads(
            data,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
            parse_int=_parse_int,
        )
    except RecursionError as exc:
        # Aşırı derin belge C ayrıştırıcısının kendi recursion sınırına takılır
        raise StrictJSONError(f"JSON nesting exceeds {MAX_DEPTH} levels") from exc
    _check_tree(result)
    return result
