"""Resolve login aliases consistently for password verification and Axes."""
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.db.models import Q, Value
from django.db.models.functions import Lower


def resolve(identifier):
    if not isinstance(identifier, str) or not identifier:
        return None
    users = get_user_model()._default_manager
    matches = list(users.annotate(email_lower=Lower("email")).filter(
        Q(username=identifier) | (Q(email_lower=Lower(Value(identifier))) & ~Q(email=""))
    ).order_by("pk")[:2])
    return matches[0] if len(matches) == 1 else None


def axes_username(request, credentials=None):
    identifier = (credentials or {}).get("username")
    if identifier is None and request is not None:
        identifier = request.POST.get("username", request.POST.get("auth-username"))
    user = resolve(identifier)
    return user.get_username() if user else identifier


class UsernameEmailBackend(ModelBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        if username is None:
            username = kwargs.get(get_user_model().USERNAME_FIELD)
        if username is None or password is None:
            return None
        user = resolve(username)
        if user is None:
            get_user_model()().set_password(password)
            return None
        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None
