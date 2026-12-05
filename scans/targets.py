import ipaddress
from django.core.exceptions import ValidationError
from sni import SNIError, normalize_server_name
from sshkeys import HostKeyError, canonical_host_key

def target_config(asset):
    try:
        ip = ipaddress.ip_address(asset.target_ip or '')
    except ValueError:
        raise ValidationError('A pinned IPv4 address is required.')
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback or ip.is_reserved or ip == ipaddress.ip_address('255.255.255.255'):
        raise ValidationError('Unsupported target address.')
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
    return {'ip':str(ip),'port':asset.port,'protocol':asset.protocol,'server_name':server_name or '','ssh_host_key':ssh_key,'ssh_host_key_sha256':ssh_fingerprint}
