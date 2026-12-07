import os
from pathlib import Path
BASE_DIR=Path(__file__).resolve().parent.parent
SECRET_KEY=os.environ["DJANGO_SECRET_KEY"]
DEBUG=False
ALLOWED_HOSTS=["localhost","127.0.0.1"] + [h.strip() for h in os.getenv("QA_EXTRA_HOSTS", "").split(",") if h.strip()]
INSTALLED_APPS=["django.contrib.admin","django.contrib.auth","django.contrib.contenttypes","django.contrib.sessions","django.contrib.messages","django.contrib.staticfiles","rest_framework","scans"]
MIDDLEWARE=["django.middleware.security.SecurityMiddleware","whitenoise.middleware.WhiteNoiseMiddleware","django.contrib.sessions.middleware.SessionMiddleware","django.middleware.common.CommonMiddleware","django.middleware.csrf.CsrfViewMiddleware","django.contrib.auth.middleware.AuthenticationMiddleware","django.contrib.messages.middleware.MessageMiddleware","django.middleware.clickjacking.XFrameOptionsMiddleware"]
ROOT_URLCONF="quantumweb.urls"
TEMPLATES=[{"BACKEND":"django.template.backends.django.DjangoTemplates","DIRS":[BASE_DIR/"templates"],"APP_DIRS":True,"OPTIONS":{"context_processors":["django.template.context_processors.request","django.contrib.auth.context_processors.auth","django.contrib.messages.context_processors.messages"]}}]
WSGI_APPLICATION="quantumweb.wsgi.application"
DATABASES={"default":{"ENGINE":"django.db.backends.postgresql","NAME":"quantumagility","USER":"quantumagility","PASSWORD":os.environ["POSTGRES_PASSWORD"],"HOST":os.getenv("QA_DB_HOST","127.0.0.1"),"PORT":os.getenv("QA_DB_PORT","55439")}}
DATABASES["default"]["OPTIONS"]={"connect_timeout":5,"options":"-c lock_timeout=5000 -c statement_timeout=15000"}
AUTH_PASSWORD_VALIDATORS=[{"NAME":"django.contrib.auth.password_validation.MinimumLengthValidator"},{"NAME":"django.contrib.auth.password_validation.CommonPasswordValidator"}]
LANGUAGE_CODE="en-gb"
TIME_ZONE="UTC"
USE_I18N=True
USE_TZ=True
STATIC_URL="/static/"
STATIC_ROOT=BASE_DIR/"staticfiles"
DEFAULT_AUTO_FIELD="django.db.models.BigAutoField"
LOGIN_URL="/admin/login/"
REST_FRAMEWORK={"DEFAULT_PERMISSION_CLASSES":["rest_framework.permissions.IsAdminUser"],"DEFAULT_AUTHENTICATION_CLASSES":["rest_framework.authentication.SessionAuthentication"]}

from quantumweb.brokerconf import lab_broker, read_url
# Broker URL'leri secret dosyalarından okunur (QA_BROKER_URL_FILE); docs/celery-redis-security.md
CELERY_BROKER_URL=lab_broker()
# Yalnızca web'de: remote işlerin üreticisi (ayrı redis-scanner örneği). Tanımsızsa remote iş kuyruğa alınamaz.
QA_SCANNER_BROKER_URL=read_url("QA_SCANNER_BROKER_URL")
CELERY_TASK_IGNORE_RESULT=True
CELERY_WORKER_PREFETCH_MULTIPLIER=1
CELERY_TASK_TIME_LIMIT=180
# Yalnızca JSON: pickle vb. serializer'lar broker'a yazabilen birine kod çalıştırma imkânı verir
CELERY_TASK_SERIALIZER="json"
CELERY_ACCEPT_CONTENT=["json"]
CELERY_RESULT_SERIALIZER="json"
CELERY_RESULT_ACCEPT_CONTENT=["json"]
CELERY_EVENT_SERIALIZER="json"
# Lab işleri varsayılan kuyruğa, remote taramalar yalnızca açıkça "scanner" kuyruğuna gider (job_views.launch)
CELERY_TASK_DEFAULT_QUEUE="celery"
# Broker'a yazabilen biri remote-control komutlarıyla (add_consumer, shutdown, rate_limit) worker'ı
# yönlendiremesin; uygulama bu özelliği kullanmıyor. Task olayları da kapalı tutulur.
CELERY_WORKER_ENABLE_REMOTE_CONTROL=False
CELERY_WORKER_SEND_TASK_EVENTS=False
CELERY_TASK_SEND_SENT_EVENT=False

QA_CONTAINER_MODE=os.getenv("QA_CONTAINER_MODE")=="1"

INSTALLED_APPS += ['django_otp','django_otp.plugins.otp_totp','django_otp.plugins.otp_static','two_factor']
MIDDLEWARE.insert(MIDDLEWARE.index('django.contrib.auth.middleware.AuthenticationMiddleware')+1,'django_otp.middleware.OTPMiddleware')
MIDDLEWARE.insert(MIDDLEWARE.index('django_otp.middleware.OTPMiddleware')+1,'quantumweb.security.AdminOTPRequired')
LOGIN_URL='two_factor:login'
LOGIN_REDIRECT_URL='/'
TWO_FACTOR_PATCH_ADMIN=True
TWO_FACTOR_ISSUER='QuantumAgility'

QA_HTTPS = os.getenv('QA_HTTPS') == '1'
from ipaddress import ip_address
from django.core.exceptions import ImproperlyConfigured
try:
    QA_TRUSTED_PROXY_IPS = frozenset(str(ip_address(v.strip())) for v in os.getenv('QA_TRUSTED_PROXY_IPS', '').split(',') if v.strip())
except ValueError:
    raise ImproperlyConfigured('Invalid trusted proxy IP configuration') from None
if QA_HTTPS and not QA_TRUSTED_PROXY_IPS:
    raise ImproperlyConfigured('HTTPS requires explicit trusted proxy IPs')
MIDDLEWARE.insert(0, 'quantumweb.security.TrustedProxyHeaders')
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_AGE = 1800
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
if QA_HTTPS:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
    SECURE_SSL_REDIRECT = True
    SECURE_REFERRER_POLICY = 'same-origin'

# Database-backed password throttling; OTP devices retain their own throttling.
from datetime import timedelta
INSTALLED_APPS += ['axes']
AUTHENTICATION_BACKENDS = ['axes.backends.AxesStandaloneBackend', 'quantumweb.authentication.UsernameEmailBackend']
MIDDLEWARE += ['axes.middleware.AxesMiddleware']
AXES_FAILURE_LIMIT = 5
AXES_COOLOFF_TIME = timedelta(minutes=15)
AXES_LOCKOUT_PARAMETERS = ['username']
AXES_RESET_ON_SUCCESS = True
AXES_ENABLE_ACCESS_FAILURE_LOG = True
AXES_SENSITIVE_PARAMETERS = ['username', 'password', 'token', 'otp_token']
AXES_LOCKOUT_PARAMETERS = ['username', 'ip_address']
AXES_CLIENT_IP_CALLABLE = 'quantumweb.security.client_ip'
MIDDLEWARE.insert(MIDDLEWARE.index('django_otp.middleware.OTPMiddleware')+1, 'scans.session_metadata.SessionMetadata')

QA_ACTIVE_SCANNER = os.getenv("QA_ACTIVE_SCANNER") == "1"
QA_SCANNER_WORKER = os.getenv("QA_SCANNER_WORKER") == "1"
# Managed active scanner için ağ politikası dosyası (netpolicy.py); boşsa remote tarama fail-closed
QA_NETWORK_POLICY = os.getenv("QA_NETWORK_POLICY", "").strip()
AXES_USERNAME_CALLABLE = 'quantumweb.authentication.axes_username'
