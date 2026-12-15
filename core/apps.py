from django.apps import AppConfig


class CoreConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "core"
    verbose_name = "Ядро"

    def ready(self):
        from django.contrib.auth.signals import user_logged_in

        from core.sessions import LAST_ACCOUNT_FLAG

        def remember_last_account(sender, request, user, **kwargs):
            """Record a successful login in the *scoped* session."""
            if request is None or not getattr(user, "is_authenticated", False):
                return
            try:
                request.session[LAST_ACCOUNT_FLAG] = {
                    "uid": str(user.pk),
                    "email": user.email,
                    "nick": getattr(user, "nickname", "") or user.email.split("@")[0],
                    "scope": "admin" if getattr(request, "ht_admin_scope", False) else "guest",
                }
            except Exception:  # noqa: BLE001 - never break a login
                pass

        user_logged_in.connect(
            remember_last_account, dispatch_uid="core.remember_last_account"
        )
