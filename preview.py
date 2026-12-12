#!/usr/bin/env python3
"""
HIGHTAB — HTTP-сервис для превью-хостинга.

Боевая конфигурация рассчитана на TLS + внешний PostgreSQL (Supabase).
На превью-домене ни того, ни другого может не оказаться, поэтому здесь
поднимается та же кодовая база в режиме предпросмотра:

  * DEBUG=True, без редиректа на HTTPS;
  * обычные имена кук (без ``__Host-``) — иначе браузер их не сохранит;
  * манифест статики отключён, файлы отдаются из STATICFILES_DIRS;
  * база: Supabase, если он реально отвечает на запрос, иначе локальный
    SQLite с демо-данными и администратором.

Боевой деплой (Docker/Render/Railway) запускает ``gunicorn hightab.wsgi``
и этот файл не использует.
"""
import os
import sys
import time
import pathlib

BASE_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

PORT = int(os.environ.get("PORT", "8000"))

# --- режим предпросмотра -------------------------------------------------
os.environ.setdefault("DEBUG", "True")
os.environ["SECURE_SSL_REDIRECT"] = "False"
os.environ["COOKIE_PREFIX_MODE"] = "never"
os.environ["STATICFILES_MANIFEST"] = "False"
os.environ.setdefault("WHITENOISE_USE_FINDERS", "True")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hightab.settings")

# CSRF: домен превью заранее неизвестен, поэтому доверяем всем хостам шлюза.
# Это допустимо только вместе с DEBUG=True и выключенным редиректом на HTTPS.
_origins = os.environ.get("CSRF_TRUSTED_ORIGINS", "")
_extra = ["https://*.workbuddy.host", "https://*.workbuddy.link",
          "https://*.workbuddy.site", "https://*.workbuddy.app"]
os.environ["CSRF_TRUSTED_ORIGINS"] = ",".join([p for p in [_origins] + _extra if p])


def _supabase_works() -> bool:
    """Проверка «настоящим» запросом, а не только TCP-коннектом."""
    url = os.environ.get("DATABASE_URL")
    if not url:
        return False
    try:
        import psycopg2

        opts = {"connect_timeout": 5, "sslmode": os.environ.get("DB_SSLMODE", "require")}
        ca = os.environ.get("DB_SSLROOTCERT") or str(BASE_DIR / "var" / "supabase-ca.crt")
        if os.path.isfile(ca):
            opts["sslrootcert"] = ca
        conn = psycopg2.connect(url, **opts)
        cur = conn.cursor()
        cur.execute("select count(*) from club_seat")
        seats = cur.fetchone()[0]
        conn.close()
        print(f"[preview] Supabase OK ({seats} мест)", flush=True)
        return True
    except Exception as exc:  # noqa: BLE001
        print(f"[preview] Supabase недоступен: {exc.__class__.__name__}", flush=True)
        return False


if not _supabase_works():
    os.environ.pop("DATABASE_URL", None)   # settings перейдёт на SQLite

import django  # noqa: E402

django.setup()

from django.conf import settings  # noqa: E402
from django.core.management import call_command  # noqa: E402


def _prepare_local_db() -> None:
    call_command("migrate", verbosity=0, interactive=False)
    for cmd in ("seed_club", "ensure_admin"):
        try:
            call_command(cmd, verbosity=0)
        except Exception as exc:  # noqa: BLE001
            print(f"[preview] {cmd} пропущен: {exc.__class__.__name__}", flush=True)


if settings.DATABASES["default"]["ENGINE"].endswith("sqlite3"):
    print("[preview] готовлю локальную базу с демо-данными", flush=True)
    _prepare_local_db()

from django.contrib.staticfiles.handlers import StaticFilesHandler  # noqa: E402
from django.core.handlers.wsgi import WSGIHandler  # noqa: E402

application = StaticFilesHandler(WSGIHandler())


if __name__ == "__main__":
    from wsgiref.simple_server import make_server, WSGIRequestHandler

    class _Quiet(WSGIRequestHandler):
        def log_message(self, fmt, *args):  # noqa: A003
            pass

    # Песочница хостинга иногда держит прошлый процесс на том же порту ещё
    # несколько секунд. Без ретрая контейнер падает с EADDRINUSE и живая
    # ссылка гаснет, поэтому ждём освобождения порта.
    deadline = time.time() + 45
    while True:
        try:
            print(
                f"[preview] http://0.0.0.0:{PORT} "
                f"(db={settings.DATABASES['default']['ENGINE'].rsplit('.', 1)[-1]})",
                flush=True,
            )
            with make_server("0.0.0.0", PORT, application, handler_class=_Quiet) as httpd:
                httpd.serve_forever()
            break
        except OSError as exc:
            if time.time() > deadline:
                raise
            print(f"[preview] порт {PORT} занят ({exc.strerror}) — жду", flush=True)
            time.sleep(3)
