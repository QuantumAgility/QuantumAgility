#!/usr/bin/env bash
set -euo pipefail
APP=${1:?runtime image}; PG=${2:?postgres image}; CADDY=${3:?caddy image}
HERE=$(cd "$(dirname "$0")/.." && pwd)
N=qa-proxy-$$; W=$(mktemp -d); chmod 755 "$W"; PW=$(openssl rand -hex 24)
cleanup(){ docker rm -fv "$N-db" "$N-web" "$N-proxy" >/dev/null 2>&1 || true; docker network rm "$N-front" "$N-back" >/dev/null 2>&1 || true; rm -rf "$W"; }; trap cleanup EXIT
# Dedicated test networks, no published ports, no production bridge names.
# Allocate the proxy first and trust its actual Docker-assigned address.
docker network create --internal "$N-front" >/dev/null
docker create --name "$N-proxy" --network "$N-front" --network-alias qa.test -e QA_TLS_HOST=qa.test -e QA_TLS_PORT=8443 -v "$HERE/Caddyfile:/etc/caddy/Caddyfile:ro" "$CADDY" >/dev/null
docker start "$N-proxy" >/dev/null
PROXY_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$N-proxy")
python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$PROXY_IP"
docker network create --internal "$N-back" >/dev/null
docker run -d --name "$N-db" --network "$N-back" -e POSTGRES_USER=quantumagility -e POSTGRES_DB=quantumagility -e POSTGRES_PASSWORD="$PW" "$PG" >/dev/null
for i in $(seq 30); do docker exec "$N-db" pg_isready -U quantumagility >/dev/null 2>&1 && break; sleep 1; done
ENV=(-e QA_DB_HOST="$N-db" -e QA_DB_PORT=5432 -e POSTGRES_PASSWORD="$PW" -e DJANGO_SECRET_KEY=proxy-ci-only -e QA_BROKER_URL=memory:// -e QA_HTTPS=1 -e QA_TRUSTED_PROXY_IPS=$PROXY_IP -e QA_EXTRA_HOSTS=qa.test)
docker run --rm --network "$N-back" "${ENV[@]}" "$APP" python manage.py migrate -v 0
# Test-only WSGI wrapper exposes normalized metadata and exercises real Django auth, audit and session middleware.
cat > "$W/proxy_fixture.py" <<'PY'
from quantumweb.wsgi import application as original
from django.urls import path
from quantumweb import urls
from django.http import JsonResponse
from django.contrib.auth import authenticate, login
from django.views.decorators.csrf import ensure_csrf_cookie
from quantumweb.security import client_ip
@ensure_csrf_cookie
def inspect(request):
    if request.method == 'POST':
        u=authenticate(request, username='proxy-test', password=request.POST.get('password',''))
        if u: login(request,u)
    return JsonResponse({'ip':client_ip(request),'secure':request.is_secure(),'authenticated':request.user.is_authenticated,'session':request.session.get('qa_metadata')})
urls.urlpatterns.insert(0,path('proxy-fixture/',inspect))
application=original
PY
chmod 644 "$W/proxy_fixture.py"
docker run --rm --network "$N-back" "${ENV[@]}" "$APP" python manage.py shell -c "from django.contrib.auth import get_user_model; get_user_model().objects.create_user(username='proxy-test',password='fixture-password')" >/dev/null
docker create --name "$N-web" --network "$N-back" "${ENV[@]}" -v "$W/proxy_fixture.py:/app/proxy_fixture.py:ro" "$APP" gunicorn proxy_fixture:application --bind 0.0.0.0:8000 >/dev/null
docker network connect --alias web "$N-front" "$N-web"; docker start "$N-web" >/dev/null
for i in $(seq 30); do docker exec "$N-proxy" test -f /data/caddy/pki/authorities/local/root.crt && break; sleep 1; done
docker cp "$N-proxy:/data/caddy/pki/authorities/local/root.crt" "$W/root.crt"; chmod 644 "$W/root.crt"
cat > "$W/client.py" <<'PY'
import urllib.request as u, urllib.parse, ssl, json, http.cookiejar, socket
class NoRedirect(u.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
ctx=ssl.create_default_context(cafile='/fixture/root.crt'); jar=http.cookiejar.CookieJar(); op=u.build_opener(u.HTTPSHandler(context=ctx),u.HTTPCookieProcessor(jar),NoRedirect())
base='https://qa.test:8443'; spoof={'X-Forwarded-For':'192.0.2.99','X-Forwarded-Proto':'http','Forwarded':'for=192.0.2.99','X-Real-IP':'192.0.2.99'}
def req(url,headers={},data=None):
    try: return op.open(u.Request(url,headers=headers,data=data),timeout=10)
    except u.HTTPError as e: return e
r=req(base+'/proxy-fixture/',spoof); d=json.load(r); assert d['secure'] and d['ip']!='192.0.2.99',d; ip=d['ip']; print('PASS real TLS, CA validation and spoof overwrite',ip)
assert any('Secure' in v for v in r.headers.get_all('Set-Cookie',[])); print('PASS secure CSRF cookie')
assert req('http://qa.test:8080/proxy-fixture/').status==308; print('PASS HTTP redirect')
assert req(base+'/proxy-fixture/',data=b'password=fixture-password').status==403; print('PASS CSRF rejects missing token')
token=next(c.value for c in jar if c.name=='csrftoken'); h={**spoof,'X-CSRFToken':token,'Referer':base+'/proxy-fixture/','Content-Type':'application/x-www-form-urlencoded'}
r=req(base+'/proxy-fixture/',h,b'password=fixture-password'); assert json.load(r)['authenticated']; assert any('sessionid=' in v and 'Secure' in v and 'HttpOnly' in v for v in r.headers.get_all('Set-Cookie',[])); print('PASS authenticated secure session cookie')
d=json.load(req(base+'/proxy-fixture/',spoof)); assert d['session']['ip']==ip,d; print('PASS session metadata')
for i in range(6): req(base+'/proxy-fixture/',{**h,'X-CSRFToken':next(c.value for c in jar if c.name=='csrftoken'),'X-Forwarded-For':f'192.0.2.{i+1}'},b'password=wrong')
print('PASS repeated spoofed login attempts submitted')
PY
chmod 644 "$W/client.py"
docker run --rm --network "$N-front" -v "$W:/fixture:ro" "$APP" python /fixture/client.py
docker run --rm --network "$N-back" "$APP" python -c "import http.client;c=http.client.HTTPConnection('$N-web',8000,timeout=5);c.request('GET','/proxy-fixture/',headers={'Host':'qa.test','X-Forwarded-For':'192.0.2.99','X-Forwarded-Proto':'https'});r=c.getresponse();assert r.status==301,r.status;print('PASS backend spoof cannot bypass HTTPS redirect')"
# Gunicorn, kendi forwarded_allow_ips listesindeki (varsayılan loopback) eşlerden gelen X-Forwarded-Proto ile
# wsgi.url_scheme'i https yapar; Django başlık yokken bu değere döner. Web container'ının içinden loopback ile
# sahte başlık HTTPS sayılmamalı (yönlendirme 301 kalmalı).
docker exec "$N-web" python -c "import http.client;c=http.client.HTTPConnection('127.0.0.1',8000,timeout=5);c.request('GET','/proxy-fixture/',headers={'Host':'qa.test','X-Forwarded-Proto':'https','X-Forwarded-Ssl':'on','X-Forwarded-Protocol':'ssl'});r=c.getresponse();assert r.status==301,r.status;print('PASS loopback spoof inside the web container cannot gain HTTPS (gunicorn trusts no forwarder)')"
docker run --rm --network "$N-back" "${ENV[@]}" "$APP" python manage.py shell -c "from scans.security_events import SecurityEvent; from axes.models import AccessAttempt; a=SecurityEvent.objects.filter(event='login',actor='proxy-test').last(); assert a and a.ip and not a.ip.startswith('192.0.2.'),a; q=AccessAttempt.objects.filter(username='proxy-test'); assert q.count()==1 and q.first().failures_since_start>=5,list(q.values()); assert q.first().ip_address==a.ip; print('PASS audit and Axes share verified IP')"
# No published ports and proxy has only frontend membership.
python3 -c 'import json,sys; a,b=json.load(sys.stdin); assert not a["HostConfig"]["PortBindings"] and not b["HostConfig"]["PortBindings"]; assert len(b["NetworkSettings"]["Networks"])==1; print("PASS isolated topology")' < <(docker inspect "$N-web" "$N-proxy")
echo ALL_PROXY_PASS
