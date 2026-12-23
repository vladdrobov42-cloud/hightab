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
    base = getattr(settings, "PUBLIC_URL", "")
    if not base:
        # Render не требует PUBLIC_HOST, а ALLOWED_HOSTS там '*' — поэтому
        # берём host из запроса. Подмена Host здесь ничего не даёт атакующему:
        # он увидит свой же хост в ответе на свой же запрос, а Constant
        # подменяется явно заданным PUBLIC_HOST, если он есть.
        try:
            host = request.get_host()
            if host and "://" not in host:
                base = f"https://{host}"
        except Exception:  # noqa: BLE001 — DisallowedHost и ему подобные
            base = ""
    lines = [
        f"Contact: {contact}",
        f"Expires: {expires}",
        "Preferred-Languages: ru, en",
        # RFC 9116: Canonical должен указывать на этот же файл на настоящем
        # домене. Заглушка example.com хуже, чем отсутствие поля — сканер
        # решит, что файл не belongs сайту. Policy добавляем только если
        # страница действительно существует, чтобы не вести на 404.
        *([f"Canonical: {base}/.well-known/security.txt"] if base else []),
        *([f"Policy: {base}/security-policy/"] if base else []),
        "",
        "# Сообщайте об уязвимостях на этот адрес. Не открывайте публичный",
        "# issue: сначала дайте время на исправление.",
    ]
    return HttpResponse("\n".join(lines), content_type="text/plain; charset=utf-8")


@require_GET
@cache_control(no_store=True)
def cyberpassport_txt(request):
    """
    Подтверждение владения доменом для CyberPassport.

    Точное содержимое выдаётся сервисом при проверке и задаётся переменной
    CYBERPASSPORT_VERIFICATION (например, ``cp-verification=<токен>`` или
    просто токен — как указано в задании). Пока переменная не задана,
    отдаём 404: выдуманный файл подтверждения хуже, чем его отсутствие.
    """
    token = (getattr(settings, "CYBERPASSPORT_VERIFICATION", "") or "").strip()
    if not token:
        return HttpResponse("not found", status=404, content_type="text/plain; charset=utf-8")
    return HttpResponse(token, content_type="text/plain; charset=utf-8")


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
