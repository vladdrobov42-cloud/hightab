"""
Служебные ответы для сканеров и исследователей безопасности.

``/.well-known/security.txt`` — это RFC 9116: стандартный способ сказать
«куда сообщать об уязвимости». Без него находку отправляют в поддержку или
публикуют в твиттере; с ним — присылают туда, где её прочтут в тот же день.
Крупные сервисы держат этот файл именно поэтому.
"""
from __future__ import annotations

from django.conf import settings
from django.http import HttpResponse
from django.utils import timezone
from django.views.decorators.cache import cache_control
from django.views.decorators.http import require_GET


@require_GET
@cache_control(public=True, max_age=86400)
def security_txt(request):
    contact = getattr(settings, "SECURITY_CONTACT", "") or "mailto:security@example.com"
    expires = (timezone.now() + timezone.timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"Contact: {contact}",
        f"Expires: {expires}",
        "Preferred-Languages: ru, en",
        "Canonical: https://example.com/.well-known/security.txt",
        "Policy: https://example.com/security-policy",
        "",
        "# Сообщайте об уязвимостях на этот адрес. Не открывайте публичный",
        "# issue: сначала дайте время на исправление.",
    ]
    return HttpResponse("\n".join(lines), content_type="text/plain; charset=utf-8")


@require_GET
def robots_txt(request):
    """
    Закрыть от индексации всё, что не для поисковиков.

    ``Disallow`` не защищает данные — он только просит вежливых ботов не
    индексировать. Настоящая защита — авторизация, и она здесь есть. Но
    админский префикс в выдаче Google не нужен никому.
    """
    panel = getattr(settings, "ADMIN_URL_PREFIX", "control-tower-7f3a").strip("/")
    body = "\n".join([
        "User-agent: *",
        "Allow: /",
        "Disallow: /account/",
        f"Disallow: /{panel}/",
        "Disallow: /healthz/",
        "",
    ])
    return HttpResponse(body, content_type="text/plain; charset=utf-8")
