import hashlib, json
from django.core.exceptions import ValidationError
from netpolicy import NetworkPolicyError, TargetDenied, classify, load_policy
from sni import SNIError, normalize_server_name
from sshkeys import HostKeyError, canonical_host_key

TARGET_SCHEMA = 'qa-target-2'
# Snapshot alanları ve beklenen tipleri; fazla veya eksik alan, yanlış tip -> bozuk snapshot
TARGET_FIELDS = {'snapshot_schema':str,'ip':str,'port':int,'protocol':str,'address_class':str,'server_name':str,'ssh_host_key':str,'ssh_host_key_sha256':str}

def snapshot_shape_error(snapshot):
    """Snapshot yapısı geçerliyse None, değilse kısa bir neden döndürür."""
    if not isinstance(snapshot, dict): return 'snapshot is not an object'
    if set(snapshot) != set(TARGET_FIELDS): return 'unexpected snapshot fields'
    for name, kind in TARGET_FIELDS.items():
        value = snapshot[name]
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)): return f'invalid snapshot field: {name}'
    if snapshot['address_class'] not in ('global','private'): return 'invalid address class'
    return None

def snapshot_digest(snapshot):
    """Kanonik JSON üzerinden SHA-256; private onayı bu özete bağlanır."""
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(',',':'), ensure_ascii=False, allow_nan=False).encode('utf-8')).hexdigest()

def network_policy():
    """Güvenilir deployment yapılandırmasından ağ politikasını yükler; eksikse fail-closed."""
    from django.conf import settings
    if not settings.QA_NETWORK_POLICY:
        raise ValidationError('Network policy is not configured; remote scanning is disabled.')
    try:
        return load_policy(settings.QA_NETWORK_POLICY)
    except NetworkPolicyError as exc:
        raise ValidationError(f'Network policy is invalid: {exc}')

def target_config(asset, policy=None):
    """Remote hedefin doğrulanmış ve normalize edilmiş snapshot'ı.

    Snapshot eşitliği yetkinin sürmesi için gereklidir: IP, port, protokol, SNI, SSH anahtarı,
    parmak izi veya adres sınıfı (global/private) değişirse yetki geçersiz olur.
    """
    try:
        decision = classify(asset.target_ip or '', policy if policy is not None else network_policy())
    except TargetDenied as exc:
        raise ValidationError(f'Unsupported target address: {exc}.')
    if asset.protocol not in ('tls','ssh') or not asset.port or not 1 <= asset.port <= 65535:
        raise ValidationError('Protocol and port required.')
    # SNI kuralları sni.py'de; boş değer SNI gönderilmeyeceği anlamına gelir
    try:
        server_name = normalize_server_name(asset.server_name)
    except SNIError as exc:
        raise ValidationError(f'Invalid TLS server name: {exc}.')
    ssh_key, ssh_fingerprint = '', ''
    if asset.protocol == 'ssh':
        # Ham metin değil, ayrıştırılıp yeniden serileştirilmiş anahtar snapshot'a girer
        try:
            key = canonical_host_key(asset.ssh_host_key)
        except HostKeyError as exc:
            raise ValidationError(f'Invalid SSH public host key: {exc}.')
        ssh_key, ssh_fingerprint = key.openssh, key.fingerprint
    # Snapshot şeması: anahtar veya parmak izi değişirse eşitlik bozulur ve yetki geçersiz olur
    return {'snapshot_schema':TARGET_SCHEMA,'ip':str(decision.address),'port':asset.port,'protocol':asset.protocol,'address_class':decision.category,'server_name':server_name or '','ssh_host_key':ssh_key,'ssh_host_key_sha256':ssh_fingerprint}
