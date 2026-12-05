import ipaddress, re, base64
from django.core.exceptions import ValidationError

def target_config(asset):
    try:
        ip = ipaddress.ip_address(asset.target_ip or '')
    except ValueError:
        raise ValidationError('A pinned IPv4 address is required.')
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback or ip.is_reserved or ip == ipaddress.ip_address('255.255.255.255'):
        raise ValidationError('Unsupported target address.')
    if asset.protocol not in ('tls','ssh') or not asset.port or not 1 <= asset.port <= 65535:
        raise ValidationError('Protocol and port required.')
    if asset.server_name and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', asset.server_name):
        raise ValidationError('Invalid TLS server name.')
    if asset.protocol == 'ssh':
        parts = asset.ssh_host_key.split()
        if len(parts)!=2 or parts[0] not in ('ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'):
            raise ValidationError('Supply a trusted SSH public host key: algorithm and base64 key.')
        try:
            raw = base64.b64decode(parts[1], validate=True)
            n = int.from_bytes(raw[:4], 'big')
            if raw[4:4+n].decode() != parts[0] or len(raw) <= 4+n: raise ValueError()
        except (ValueError, UnicodeError):
            raise ValidationError('Invalid SSH public host key.')
    return {'ip':str(ip),'port':asset.port,'protocol':asset.protocol,'server_name':asset.server_name,'ssh_host_key':asset.ssh_host_key}
