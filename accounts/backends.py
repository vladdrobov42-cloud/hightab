"""Authentication backend: email + password, with lockout accounting."""
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend


class EmailBackend(ModelBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        email = kwargs.get("email") or username
        if not email or password is None:
            return None
        User = get_user_model()
        user = User.objects.get_by_email(email)
        if user is None:
            # run a dummy hash so timing does not reveal whether the account exists
            User().set_password(password)
            return None
        # A security ban is checked before anything else — no second factor,
        # recovery code or password reset may walk around it.
        if getattr(user, "is_banned", False):
            return None
        if user.is_locked:
            return None
        if user.check_password(password):
            if user.failed_logins:
                user.reset_failures()
            return user if self.user_can_authenticate(user) else None
        user.register_failure(settings.LOGIN_MAX_ATTEMPTS, settings.LOGIN_LOCKOUT_MINUTES)
        return None

    def get_user(self, user_id):
        User = get_user_model()
        try:
            user = User.objects.get(pk=user_id)
        except User.DoesNotExist:
            return None
        return None if getattr(user, "is_banned", False) else user
