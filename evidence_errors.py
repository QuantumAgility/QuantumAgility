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


class VerifierFailure(RuntimeError):
    """Doğrulama işlemi bir karar üretemedi (OpenSSL çalışmadı, zaman aşımı, provider/anahtar yükleme hatası).

    Bu bir "imza geçersiz" iddiası değildir; sonuç belirsizdir ve kanıt reddedilmiş sayılır.
    ValueError alt sınıfı değildir: ValueError'ı "beklenen ret" olarak yakalayan kod
    (ör. key lifecycle drill) bu hatayı yanlışlıkla başarılı bir ret testi saymamalıdır.
    """
