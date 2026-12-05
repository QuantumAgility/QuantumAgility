"""Evidence doğrulama hata sınıfları.

Hepsi ValueError alt sınıfıdır; böylece ValueError yakalayan mevcut kod
(assurance ekranı, key lifecycle drill) davranışını korur. Testler ise
doğrulamanın hangi nedenle reddedildiğini kesin olarak ayırt edebilir.
"""


class EvidenceError(ValueError):
    """Tüm evidence doğrulama hatalarının tabanı."""


class SchemaError(EvidenceError):
    """Bundle yapısı, şeması veya alan tipleri beklenenle uyuşmuyor."""


class PolicyError(EvidenceError):
    """İmza politikası doğrulayıcının kabul ettiği politikalar arasında değil veya geçersiz."""


class SignerError(EvidenceError):
    """Güvenilir anahtar eksik, yanlış algoritmada, güvenilmeyen veya bilinen bir test anahtarı."""


class IntegrityError(EvidenceError):
    """Rapor baytları manifest'teki boyut veya SHA-256 ile uyuşmuyor."""


class SignatureInvalid(EvidenceError):
    """Kriptografik imza doğrulaması başarısız."""
