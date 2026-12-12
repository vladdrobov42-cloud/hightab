"""
Тридцать проверок сайта и панели. Запуск:

    python scripts/audit_30.py

Скрипт сам создаёт временную БД и не трогает боевую. Каждая проверка
печатает OK / FAIL; ненулевой exit-код означает, что что-то сломано.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

os.environ.update(
    DEBUG="True", DATABASE_URL="", DJANGO_SECRET_KEY="audit-0123456789abcdef0123456789abcdef",
    COOKIE_PREFIX_MODE="never", SECURE_SSL_REDIRECT="False", HIBP_ENABLED="False",
    MASTER_ENCRYPTION_KEY="0" * 64, FIELD_ENCRYPTION_KEY="0" * 64,
    ADMIN_EMAIL="owner@hightab.by", ADMIN_PASSWORD="Str0ng-Smoke-Passphrase-9x!",
    WAF_ENABLED="True",
)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hightab.settings")

import django  # noqa: E402

django.setup()

from django.core.cache import cache  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.test import Client  # noqa: E402

call_command("migrate", verbosity=0, interactive=False)
call_command("createcachetable", verbosity=0)
# Счётчики лимитов живут в общей таблице и переживают перезапуск процесса —
# это правильно в бою, но мешает повторять аудит. Очищаем их в начале прогона.
cache.clear()
call_command("seed_club", verbosity=0)

from accounts.models import User  # noqa: E402
from club.models import Booking  # noqa: E402
from core.audit_chain import verify  # noqa: E402
from core import mfa  # noqa: E402

PANEL = "/control-tower-7f3a/"
results: list[tuple[int, str, bool, str]] = []


def check(n: int, name: str, ok: bool, detail: str = "") -> None:
    results.append((n, name, bool(ok), detail))
    print(f"{n:2}. {'OK  ' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


def make_client(role="owner", login=True):
    u = User.objects.get_by_email("owner@hightab.by")
    u.role = role
    u.is_staff = role != "client"
    u.is_superuser = role == "owner"
    u.save()
    c = Client()
    if login:
        if role == "client":
            c.force_login(u)
        else:
            c.force_login(u)
    return c, u


# ---------------------------------------------------------------- public site
anon = Client()
public = ["/", "/about/", "/pcs/", "/booking/", "/contacts/", "/news/", "/api/slots/",
          "/healthz/", "/robots.txt", "/.well-known/security.txt"]
for i, path in enumerate(public, start=1):
    r = anon.get(path)
    check(i, f"публичная страница {path}", r.status_code in (200, 301, 302),
          f"HTTP {r.status_code}")

# 11 — 404 handler. Django подменяет его технической страницей в DEBUG=True,
# поэтому явно проверяем в прод-режиме.
from django.test import override_settings  # noqa: E402
with override_settings(DEBUG=False, ALLOWED_HOSTS=["testserver", "localhost"]):
    r = anon.get("/net-takoy-stranitsy/")
check(11, "кастомная 404", r.status_code == 404 and b"HIGHTAB" in r.content,
      f"HTTP {r.status_code}")

# 12 — login form protected by rate limit
r = anon.post("/account/login/", {"email": "x@example.com", "password": "wrong"})
check(12, "логин отклоняет неверные данные", r.status_code in (200, 403, 429))

# 13 — registration validation
r = anon.post("/account/register/", {"email": "bad", "password": "x"})
check(13, "регистрация отклоняет мусор", r.status_code in (200, 400, 429))

# 14 — booking POST from an anonymous user redirects to registration (PRG),
# authenticated with empty data must be rejected by the form, not crash.
r = anon.post("/booking/", {})
anon_ok = r.status_code in (302, 429) and "/account/register/" in r.get("Location", "")
c_auth, _ = make_client("client")
r2 = c_auth.post("/booking/", {})
check(14, "бронирование без данных не падает",
      anon_ok and r2.status_code in (200, 400, 429),
      f"anon={r.status_code} auth={r2.status_code}")

# 15 — security headers on public pages
r = anon.get("/")
h = r.headers
check(15, "CSP + nosniff + referrer на сайте",
      "content-security-policy" in h and h.get("x-content-type-options") == "nosniff"
      and "referrer-policy" in h)

# 15b — security.txt must not advertise example.com as its canonical home
r = anon.get("/.well-known/security.txt")
body = r.content.decode()
check(30, "security.txt без заглушки example.com",
      all("example.com" not in line for line in body.splitlines()
          if line.startswith("Canonical:") or line.startswith("Policy:"))
      and "Canonical:" in body and "Policy:" in body,
      " / ".join(line for line in body.splitlines()
                 if line.startswith(("Canonical:", "Policy:"))))

# ------------------------------------------------------------------ admin gate
# 16 — anonymous can't reach panel
r = anon.get(PANEL)
check(16, "панель закрыта анониму", r.status_code in (302, 403))

# 17 — customer can't reach panel
c_user, _ = make_client("client")
r = c_user.get(PANEL + "dashboard/")
check(17, "панель закрыта обычному пользователю", r.status_code in (302, 403))

c, owner = make_client("owner")

# 18-24 — operational tabs
ops = [("dashboard/", "Обзор"), ("calendar/", "Календарь"), ("guests/", "Гости"),
       ("search/?q=TST", "Поиск"), ("security/", "Безопасность"),
       ("step-up/", "Step-up"), ("", "Index")]
for j, (path, label) in enumerate(ops, start=18):
    r = c.get(PANEL + path)
    check(j, f"вкладка панели: {label}", r.status_code == 200, f"HTTP {r.status_code}")

# 25 — stock admin index uses the shared stylesheet and sidebar
r = c.get(PANEL)
html = r.content.decode(errors="ignore")
check(25, "штатный admin использует общий стиль",
      "admin_panel.css" in html and "ht-side" in html)

# 26 — all stock admin changelists render with the shared style
models = ["club_booking", "club_seat", "club_tariff", "club_news",
          "club_contactmessage", "club_auditlog", "accounts_user"]
broken = []
for m in models:
    r = c.get(PANEL + f"{m.split('_')[0]}/{m.split('_', 1)[1]}/")
    if r.status_code != 200 or "admin_panel.css" not in r.content.decode(errors="ignore"):
        broken.append(f"{m}:{r.status_code}")
check(26, "все справочники admin в одном стиле", not broken, ", ".join(broken))

# 27 — support role can't edit prices or export
c_sup, _ = make_client("support")
r1 = c_sup.get(PANEL + "security/")
r2 = c_sup.get(PANEL + "export/bookings.csv")
check(27, "роль support ограничена", r1.status_code in (302, 403) and r2.status_code in (302, 403),
      f"security={r1.status_code} export={r2.status_code}")

# 28 — audit chain intact
v = verify()
check(28, "цепочка аудита цела", v.get("ok") is True, str(v.get("reason", "")))

# 29 — WAF blocks a classic payload
r = anon.get("/news/?q=%24%7Bjndi%3Aldap%3A%2F%2Fevil%7D")
check(29, "WAF блокирует JNDI", r.status_code == 403, f"HTTP {r.status_code}")

# 32 — admin login accepts a recovery code
secret = mfa.generate_totp_secret()
mfa.TOTPSecret = __import__("accounts.models", fromlist=["TOTPSecret"]).TOTPSecret
from accounts.models import TOTPSecret, RecoveryCode  # noqa: E402

TOTPSecret.objects.update_or_create(user=owner, defaults={"secret": secret, "confirmed": True})
owner.mfa_enabled = True
owner.save(update_fields=["mfa_enabled"])
code = mfa.generate_recovery_codes(count=1)[0]
RecoveryCode.objects.create(user=owner, code_hash=mfa.hash_recovery_code(code))
c2 = Client()
r = c2.post("/account/admin-login/",
           {"email": "owner@hightab.by", "password": "Str0ng-Smoke-Passphrase-9x!", "totp": code})
check(32, "вход в панель по коду восстановления", r.status_code == 302,
      f"HTTP {r.status_code}")

failed = [x for x in results if not x[2]]
print(f"\nИТОГО: {len(results) - len(failed)}/{len(results)} проверок пройдено")
if failed:
    print("Провалены:", ", ".join(str(x[0]) for x in failed))
    sys.exit(1)
