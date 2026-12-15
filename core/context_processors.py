from django.conf import settings


def site_context(request):
    return {
        "SUPPORT_EMAIL": settings.SUPPORT_EMAIL,
        "SUPPORT_PHONE": settings.SUPPORT_PHONE,
        "SUPPORT_PHONE_TEL": "".join(ch for ch in settings.SUPPORT_PHONE if ch.isdigit() or ch == "+"),
    }


def last_account(request):
    """Hint on the login forms: who signed in here most recently."""
    from core.sessions import read_last_account

    data = read_last_account(request)
    if not data:
        return {}
    return {"last_account": {
        "nick": str(data.get("nick") or data.get("email") or "")[:80],
        "email": str(data.get("email") or "")[:120],
        "scope": data.get("scope") if data.get("scope") in ("admin", "guest") else "guest",
    }}


def panel_context(request):
    """
    Навигация панели для стандартных страниц Django admin.

    Операционные вкладки получают ``ht_nav`` из ``admin_context()`` во view;
    у штатных страниц admin такого вызова нет, поэтому подмешиваем тот же
    словарь здесь — и «Складные разделы» выглядят identically, и роли
    respected через общую матрицу ``User.can()``.
    """
    from club.admin_views import admin_context

    prefix = getattr(settings, "ADMIN_URL_PREFIX", "control-tower-7f3a").strip("/")
    if not request.path.startswith(f"/{prefix}/"):
        return {}
    if not getattr(request.user, "is_authenticated", False) or not request.user.is_staff:
        return {}
    return admin_context(request)
