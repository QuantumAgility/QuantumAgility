from scans.security_events import SecurityEvent, record_event
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import render
from django.views.decorators.http import require_safe
from axes.models import AccessLog, AccessFailureLog

@login_required
@require_safe
def security_dashboard(request):
    if not request.user.is_superuser or not request.user.is_verified():
        return HttpResponseForbidden()
    return render(request, 'security_dashboard.html', {
        'events': SecurityEvent.objects.all()[:100],
        'successes': AccessLog.objects.order_by('-attempt_time')[:100],
        'failures': AccessFailureLog.objects.order_by('-attempt_time')[:100],
    })

from django.contrib.sessions.models import Session
from django.contrib.auth import get_user_model, SESSION_KEY, HASH_SESSION_KEY, BACKEND_SESSION_KEY
from django.utils import timezone
from django.utils.crypto import salted_hmac, constant_time_compare
from django.conf import settings
from django.views.decorators.http import require_POST
from django.shortcuts import redirect
from django.contrib import messages
from django.db import transaction
import logging

logger = logging.getLogger('quantumagility.security')

def session_reference(key):
    return salted_hmac('qa.session.reference.v1', key, algorithm='sha256').hexdigest()

def authenticated_sessions():
    for session in Session.objects.filter(expire_date__gt=timezone.now()).iterator():
        data = session.get_decoded()
        if not data.get(SESSION_KEY) or data.get(BACKEND_SESSION_KEY) not in settings.AUTHENTICATION_BACKENDS:
            continue
        try:
            user = get_user_model().objects.filter(pk=data[SESSION_KEY], is_active=True).first()
        except (ValueError, TypeError):
            continue
        if user and constant_time_compare(data.get(HASH_SESSION_KEY, ''), user.get_session_auth_hash()):
            yield session, user

@login_required
@require_safe
def active_sessions(request):
    if not request.user.is_superuser or not request.user.is_verified():
        return HttpResponseForbidden()
    rows = [{'reference': session_reference(s.session_key), 'username': u.get_username(),
             'expires': s.expire_date, 'current': s.session_key == request.session.session_key}
            for s, u in authenticated_sessions()]
    rows.sort(key=lambda r: (not r['current'], r['username'], r['expires']))
    return render(request, 'active_sessions.html', {'sessions': rows})

@login_required
@require_POST
def terminate_session(request):
    if not request.user.is_superuser or not request.user.is_verified():
        return HttpResponseForbidden()
    reference = request.POST.get('reference', '')
    if len(reference) != 64:
        return HttpResponseForbidden()
    for session, user in authenticated_sessions():
        if constant_time_compare(session_reference(session.session_key), reference):
            if session.session_key == request.session.session_key:
                return HttpResponseForbidden('Use Log out for your current session.')
            with transaction.atomic():
                deleted, _ = Session.objects.filter(session_key=session.session_key).delete()
                if deleted:
                    record_event('session_terminated', request, request.user, target=user.get_username())
            if deleted:
                logger.warning('Session terminated by administrator id=%s for account id=%s', request.user.pk, user.pk)
                messages.success(request, 'Session terminated.')
            break
    else:
        messages.info(request, 'Session is no longer active.')
    return redirect('active_sessions')
