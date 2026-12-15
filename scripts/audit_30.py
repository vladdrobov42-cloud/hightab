"""
Регрессионный аудит HIGHTAB (50 проверок).

Запуск:

    python scripts/audit_30.py

Скрипт работает на временной SQLite-БД и не трогает боевую. Каждая атака
выполняется с отдельного IP, после чего состояние банов сбрасывается — иначе
тест бана забанит самого себя и последующие проверки станут бесполезными.
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import sys
import time
from pathlib import Path

import pyotp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

os.environ.update(
    DEBUG="True", DATABASE_URL="", DJANGO_SECRET_KEY="audit-0123456789abcdef0123456789abcdef",
    COOKIE_PREFIX_MODE="never", SECURE_SSL_REDIRECT="False", HIBP_ENABLED="False",
    MASTER_ENCRYPTION_KEY="0" * 64, FIELD_ENCRYPTION_KEY="0" * 64,
    ADMIN_EMAIL="owner@hightab.by", ADMIN_PASSWORD="Str0ng-Smoke-Passphrase-9x!",
    WAF_ENABLED="True", BAN_ENABLED="True", BAN_ON_WAF="True",
    # Глобальные лимиты проверяются отдельно через override_settings —
    # иначе 30 последовательных прогонов уперлись бы в общий счётчик.
    RATE_LIMIT_GLOBAL_IP="0", RATE_LIMIT_GLOBAL_SUBNET="0", SCANNER_404_LIMIT="0",
)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hightab.settings")

import django  # noqa: E402

django.setup()

from django.conf import settings  # noqa: E402
from django.contrib.auth import BACKEND_SESSION_KEY, HASH_SESSION_KEY, SESSION_KEY  # noqa: E402
from django.contrib.sessions.models import Session  # noqa: E402
from django.core.cache import cache  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.db import connection  # noqa: E402
from django.test import Client, override_settings  # noqa: E402
from django.utils import timezone  # noqa: E402

call_command("migrate", verbosity=0, interactive=False)
call_command("createcachetable", verbosity=0)

from accounts.backends import EmailBackend  # noqa: E402
from accounts.models import DeviceSession, RecoveryCode, TOTPSecret, User  # noqa: E402
from club.models import AuditLog  # noqa: E402
from core import mfa  # noqa: E402
from core.audit_chain import verify  # noqa: E402
from core.bans import ban, is_banned, unban  # noqa: E402
from core.middleware import client_ip  # noqa: E402
from core.models import SecurityBan  # noqa: E402
from core.sessions import AdminSessionStore  # noqa: E402

PANEL = "/control-tower-7f3a/"
IP_PUBLIC = "198.51.100.10"
IP_OWNER = "198.51.100.20"
IP_CLIENT = "198.51.100.30"
IP_SUPPORT = "198.51.100.40"

results: list[tuple[int, str, bool, str]] = []


def force_admin(client, user):
    """Authenticate the *panel* session of a test client."""
    store = AdminSessionStore()
    store.cycle_key()
    store[SESSION_KEY] = str(user.pk)
    store[BACKEND_SESSION_KEY] = "accounts.backends.EmailBackend"
    store[HASH_SESSION_KEY] = user.get_session_auth_hash()
    store.save()
    client.cookies[settings.ADMIN_SESSION_COOKIE_NAME] = store.session_key


def check(n: int, name: str, ok: bool, detail: str = "") -> None:
    results.append((n, name, bool(ok), detail))
    print(f"{n:2}. {'OK  ' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def reset_state() -> None:
    """Вернуть тестовую БД в исходное состояние после проверки атаки."""
    SecurityBan.objects.all().delete()
    User.objects.filter(is_banned=True).update(
        is_banned=False, banned_at=None, ban_reason="")
    cache.clear()


def get_owner() -> User:
    user = User.objects.get_by_email("owner@hightab.by")
    user.role = "owner"
    user.is_staff = True
    user.is_superuser = True
    user.is_active = True
    user.is_banned = False
    user.save()
    return user


def make_client(role: str, ip: str):
    user = User.objects.get_by_email("owner@hightab.by")
    user.role = role
    user.is_staff = role != "client"
    user.is_superuser = role == "owner"
    user.is_active = True
    user.is_banned = False
    user.save()
    c = Client(REMOTE_ADDR=ip)
    c.force_login(user)
    if user.is_staff:
        force_admin(c, user)
    return c, user


reset_state()
call_command("seed_club", verbosity=0)

# ---------------------------------------------------------------- public site
anon = Client(REMOTE_ADDR=IP_PUBLIC)
public = ["/", "/about/", "/pcs/", "/booking/", "/contacts/", "/news/", "/api/slots/",
          "/healthz/", "/robots.txt", "/.well-known/security.txt"]
for i, path in enumerate(public, start=1):
    r = anon.get(path)
    check(i, f"публичная страница {path}", r.status_code in (200, 301, 302),
          f"HTTP {r.status_code}")

with override_settings(DEBUG=False, ALLOWED_HOSTS=["testserver", "localhost"]):
    r = anon.get("/net-takoy-stranitsy/")
check(11, "кастомная 404", r.status_code == 404 and b"HIGHTAB" in r.content,
      f"HTTP {r.status_code}")

r = anon.get("/")
h = r.headers
check(12, "CSP + nosniff + referrer + COOP",
      "content-security-policy" in h and h.get("x-content-type-options") == "nosniff"
      and h.get("referrer-policy") == "no-referrer"
      and "cross-origin-opener-policy" in h)

r = anon.get("/.well-known/security.txt")
body = r.content.decode()
check(13, "security.txt без заглушки example.com",
      all("example.com" not in line for line in body.splitlines()
          if line.startswith(("Canonical:", "Policy:")))
      and "Canonical:" in body and "Policy:" in body)

r = anon.post("/account/login/", {"email": "x@example.com", "password": "wrong"})
check(14, "логин отклоняет неверные данные", r.status_code in (200, 403, 429))

r = anon.post("/account/register/", {"email": "bad", "password": "x"})
check(15, "регистрация отклоняет мусор", r.status_code in (200, 400, 429))

r = anon.post("/booking/", {})
c_auth, _ = make_client("client", IP_CLIENT)
r2 = c_auth.post("/booking/", {})
check(16, "бронирование без данных не падает",
      r.status_code in (302, 429) and r2.status_code in (200, 400, 429),
      f"anon={r.status_code} auth={r2.status_code}")

# ------------------------------------------------------------------ admin gate
r = anon.get(PANEL)
check(17, "панель закрыта анониму", r.status_code in (302, 403))
reset_state()

c_user, user_client = make_client("client", IP_CLIENT)
r = c_user.get(PANEL + "dashboard/")
check(18, "панель закрыта обычному пользователю", r.status_code in (302, 403))
check(19, "попытка входа в панель не банит аккаунт",
      not (user_client.is_banned or is_banned("ip", IP_CLIENT)))
reset_state()

c, owner = make_client("owner", IP_OWNER)
ops = [("dashboard/", "Обзор"), ("calendar/", "Календарь"), ("guests/", "Гости"),
       ("search/?q=TST", "Поиск"), ("security/", "Безопасность"),
       ("step-up/", "Step-up"), ("bans/", "Баны"), ("", "Index")]
for j, (path, label) in enumerate(ops, start=20):
    r = c.get(PANEL + path)
    check(j, f"вкладка панели: {label}", r.status_code == 200, f"HTTP {r.status_code}")

r = c.get(PANEL)
html = r.content.decode(errors="ignore")
check(28, "штатный admin использует общий стиль",
      "admin_panel.css" in html and "ht-side" in html)

models = ["club_booking", "club_seat", "club_tariff", "club_news",
          "club_contactmessage", "club_auditlog", "accounts_user", "core_securityban"]
broken = []
for m in models:
    r = c.get(PANEL + f"{m.split('_')[0]}/{m.split('_', 1)[1]}/")
    if r.status_code != 200 or "admin_panel.css" not in r.content.decode(errors="ignore"):
        broken.append(f"{m}:{r.status_code}")
check(29, "все справочники admin в одном стиле", not broken, ", ".join(broken))

c_sup, _ = make_client("support", IP_SUPPORT)
r1 = c_sup.get(PANEL + "security/")
r2 = c_sup.get(PANEL + "export/bookings.csv")
r3 = c_sup.get(PANEL + "bans/")
check(30, "роль support ограничена",
      all(x.status_code in (302, 403) for x in (r1, r2, r3)),
      f"security={r1.status_code} export={r2.status_code} bans={r3.status_code}")
reset_state()

v = verify()
check(31, "цепочка аудита цела", v.get("ok") is True, str(v.get("reason", "")))

# ------------------------------------------------------------------- attacks
attack_ip = "203.0.113.77"
a = Client(REMOTE_ADDR=attack_ip)
r = a.get("/news/?q=%24%7Bjndi%3Aldap%3A%2F%2Fevil%7D")
check(32, "WAF блокирует JNDI", r.status_code == 403, f"HTTP {r.status_code}")
check(33, "WAF-срабатывание банит IP временно",
      (lambda row: bool(row and row.is_current and not row.is_permanent))(
          is_banned("ip", attack_ip)))
reset_state()

a = Client(REMOTE_ADDR=attack_ip)
r = a.post("/account/register/", {"email": "bot@example.com", "password": "Str0ng-Pass-9x!",
                                  "nickname": "bot", "website": "http://spam.example"})
check(34, "honeypot регистрации банит бота",
      r.status_code == 403 and bool(is_banned("ip", attack_ip)))
reset_state()

a = Client(REMOTE_ADDR=attack_ip)
r = a.post("/contacts/", {"name": "Bot", "contact": "x@y.z", "topic": "other",
                          "message": "spam", "website": "http://spam.example"})
check(35, "honeypot формы обратной связи банит бота",
      r.status_code == 403 and bool(is_banned("ip", attack_ip)))
reset_state()

a = Client(REMOTE_ADDR=attack_ip)
r = a.get("/.env")
check(36, "probe /.env банит сканера",
      r.status_code == 403 and bool(is_banned("ip", attack_ip)))
reset_state()

a = Client(REMOTE_ADDR=attack_ip)
r = a.generic("TRACE", "/")
check(37, "hostile method банит",
      r.status_code == 403 and bool(is_banned("ip", attack_ip)))
reset_state()

a = Client(REMOTE_ADDR=attack_ip, enforce_csrf_checks=True)
r = a.post("/account/login/", {"email": "x@example.com", "password": "wrong"})
check(38, "подделка CSRF не банит и объясняет причину",
      r.status_code == 403 and not is_banned("ip", attack_ip)
      and "Форма устарела" in r.content.decode("utf-8", "replace"))
reset_state()

with override_settings(SCANNER_404_LIMIT=3):
    a = Client(REMOTE_ADDR=attack_ip)
    for i in range(3):
        a.get(f"/net-takoy-{i}/")
check(39, "сканирование 404 не банит", not is_banned("ip", attack_ip))
reset_state()

with override_settings(RATE_LIMIT_GLOBAL_IP=2, RATE_LIMIT_GLOBAL_SUBNET=0):
    a = Client(REMOTE_ADDR=attack_ip)
    codes = [a.get("/about/").status_code for _ in range(3)]
check(40, "глобальный flood-лимит не банит",
      codes[:2] == [200, 200] and codes[2] == 429 and not is_banned("ip", attack_ip),
      str(codes))
reset_state()

# -------------------------------------------------------------- proxy / spoofing
from django.test import RequestFactory  # noqa: E402

rf = RequestFactory()
spoof = rf.get("/", REMOTE_ADDR="127.0.0.1",
               HTTP_X_FORWARDED_FOR="1.2.3.4, 198.51.100.99")
check(41, "X-Forwarded-For читается справа (анти-спуфинг)",
      client_ip(spoof) == "198.51.100.99", client_ip(spoof))
direct = rf.get("/", REMOTE_ADDR="203.0.113.99",
                HTTP_X_FORWARDED_FOR="1.2.3.4")
check(42, "X-Forwarded-For от клиента не доверяется",
      client_ip(direct) == "203.0.113.99", client_ip(direct))

a = Client(REMOTE_ADDR=attack_ip, HTTP_X_FORWARDED_FOR="1.2.3.4")
r = a.get("/about/")
check(43, "легитимный GET не заблокирован", r.status_code == 200)

# ------------------------------------------------------------------ admin gate
owner = get_owner()
c = Client(REMOTE_ADDR=IP_OWNER)
c.force_login(owner)
force_admin(c, owner)
with override_settings(ADMIN_IP_ALLOWLIST=["203.0.113.200"]):
    r = c.get(PANEL + "dashboard/")
check(44, "ADMIN_IP_ALLOWLIST реально работает и не банит",
      r.status_code == 403 and not is_banned("ip", IP_OWNER))
reset_state()

owner = get_owner()
c = Client(REMOTE_ADDR=IP_OWNER)
c.force_login(owner)
force_admin(c, owner)
with override_settings(ADMIN_WRITE_RATE_LIMIT=1):
    r1 = c.post(PANEL + "step-up/", {"password": "wrong"})
    r2 = c.post(PANEL + "step-up/", {"password": "wrong"})
check(45, "лимит изменяющих запросов панели",
      r1.status_code == 200 and r2.status_code == 429 and not is_banned("ip", IP_OWNER),
      f"{r1.status_code}/{r2.status_code}")
reset_state()

# ------------------------------------------------------------------------ mTLS
owner = get_owner()
c = Client(REMOTE_ADDR=IP_OWNER)
c.force_login(owner)
force_admin(c, owner)
with override_settings(MTLS_REQUIRED=True, MTLS_PROTECTED_PREFIXES=(PANEL,),
                       MTLS_ALLOWED_FINGERPRINTS=("abc123",)):
    r = c.get(PANEL + "dashboard/")
check(46, "mTLS без сертификата отклоняет без бана",
      r.status_code == 403 and not is_banned("ip", IP_OWNER))
reset_state()

owner = get_owner()
c = Client(REMOTE_ADDR=IP_OWNER)
c.force_login(owner)
force_admin(c, owner)
with override_settings(MTLS_REQUIRED=True, MTLS_PROTECTED_PREFIXES=(PANEL,),
                       MTLS_ALLOWED_FINGERPRINTS=("abc123",)):
    r = c.get(PANEL + "dashboard/", HTTP_X_CLIENT_VERIFY="SUCCESS",
              HTTP_X_CLIENT_CERT_FINGERPRINT="abc123")
check(47, "mTLS с доверенным сертификатом пускает", r.status_code == 200,
      f"HTTP {r.status_code}")
reset_state()

# --------------------------------------------------------- ban lifecycle / MFA
row = ban("ip", "203.0.113.91", "audit test", permanent=False, hours=1)
banned = bool(is_banned("ip", "203.0.113.91"))
unban(row, actor="audit")
check(48, "снятие бана работает", banned and not is_banned("ip", "203.0.113.91"))

owner = get_owner()
banned_user = ban("user", str(owner.pk), "audit test", user=owner)
auth = EmailBackend().authenticate(request=None, username="owner@hightab.by",
                                   password="Str0ng-Smoke-Passphrase-9x!")
check(49, "забаненный аккаунт не проходит аутентификацию",
      auth is None and bool(owner.is_banned))

owner = get_owner()
# Уникальный ключ на прогон: 30 повторов подряд не должны спотыкаться о
# ранее созданную запись DeviceSession с таким же session_key.
session_key = f"audit-{secrets.token_hex(16)}"
Session.objects.create(session_key=session_key,
                       expire_date=timezone.now() + timezone.timedelta(hours=1))
DeviceSession.objects.create(user=owner, session_key=session_key)
mfa.revoke_all_sessions(owner)
check(50, "revoke_all_sessions удаляет Django Session",
      not Session.objects.filter(session_key=session_key).exists())

owner = get_owner()
secret = mfa.generate_totp_secret()
TOTPSecret.objects.update_or_create(
    user=owner,
    defaults={"secret": secret, "confirmed": True,
              "last_used_counter": 0, "last_used_at": None},
)
owner.mfa_enabled = True
owner.save(update_fields=["mfa_enabled"])
code = mfa.generate_recovery_codes(count=1)[0]
RecoveryCode.objects.create(user=owner, code_hash=mfa.hash_recovery_code(code))
c2 = Client(REMOTE_ADDR="198.51.100.60")
r = c2.post("/account/admin-login/",
            {"email": "owner@hightab.by", "password": "Str0ng-Smoke-Passphrase-9x!",
             "totp": code})
check(51, "вход в панель по коду восстановления", r.status_code == 302,
      f"HTTP {r.status_code}")
reset_state()

with connection.cursor() as cursor:
    cursor.execute("SELECT 1 FROM core_securityban LIMIT 1")
    cursor.fetchone()
check(52, "таблица банов создана миграцией", True)

# --------------------------------------------------- дополнительная жёсткость
r = anon.get("/contacts/")
check(53, "CSRF-токен не уходит в cookie",
      settings.CSRF_USE_SESSIONS and settings.CSRF_COOKIE_NAME not in r.cookies)

owner = get_owner()
c = Client(REMOTE_ADDR=IP_OWNER)
c.force_login(owner)
force_admin(c, owner)
r = c.get("/account/")
check(54, "no-store на страницах аккаунта",
      "no-store" in r.headers.get("cache-control", ""))

check(55, "WebAuthn требует подтверждения пользователя",
      settings.WEBAUTHN_USER_VERIFICATION == "required")

owner = get_owner()
# Choose a seed whose neighbouring TOTP steps produce different codes —
# otherwise a 1-in-a-million code collision makes the replay test flaky.
for _ in range(20):
    secret = mfa.generate_totp_secret()
    totp = pyotp.TOTP(secret)
    step = int(time.time()) // 30
    codes = [totp.at((step + drift) * 30) for drift in (-1, 0, 1)]
    if len(set(codes)) == 3:
        break
TOTPSecret.objects.update_or_create(
    user=owner,
    defaults={"secret": secret, "confirmed": True,
              "last_used_counter": 0, "last_used_at": None},
)
code_now = codes[1]
first = mfa.confirm_totp(owner, code_now)
second = mfa.confirm_totp(owner, code_now)
check(56, "TOTP-код нельзя использовать дважды",
      first and not second, f"{first}/{second}")

owner = get_owner()
code = mfa.generate_recovery_codes(count=1)[0]
RecoveryCode.objects.create(user=owner, code_hash=mfa.hash_recovery_code(code))
first = mfa.consume_recovery_code(owner, code)
second = mfa.consume_recovery_code(owner, code)
check(57, "код восстановления одноразовый", first and not second)

r = anon.post("/account/register/", {
    "email": "owner@hightab.by", "password": "Another-Str0ng-Pass-9x!",
    "password2": "Another-Str0ng-Pass-9x!", "nickname": "duplicate",
    "phone": "+375251234567", "age": "25", "agree": "on",
})
check(58, "регистрация не раскрывает существование email",
      b"\u042d\u0442\u043e\u0442 email \u0443\u0436\u0435 \u0437\u0430\u0440\u0435\u0433\u0438\u0441\u0442\u0440\u0438\u0440\u043e\u0432\u0430\u043d" not in r.content)

# Gunicorn валидирует --forwarded-allow-ips как список IP, CIDR там нельзя:
# неверное значение роняет старт контейнера после успешных миграций.
entrypoint = Path(ROOT, "entrypoint.sh").read_text(encoding="utf-8")
match = re.search(r"_FORWARDED_ALLOW=\"\$\{FORWARDED_ALLOW_IPS:-([^}]*)\}\"", entrypoint)
forwarded = match.group(1) if match else ""
valid_forwarded = bool(forwarded) and all(
    _valid_ip(item) for item in forwarded.split(",") if item
)
check(59, "gunicorn --forwarded-allow-ips валиден", valid_forwarded, forwarded)

with override_settings(ALLOWED_HOSTS=["testserver"]):
    probe = Client(REMOTE_ADDR=IP_PUBLIC, HTTP_HOST="evil.example")
    health = probe.get("/healthz/")
check(60, "healthz не зависит от Host-заголовка",
      health.status_code == 200, f"HTTP {health.status_code}")

spoofed_host = Client(REMOTE_ADDR=IP_PUBLIC, HTTP_X_FORWARDED_HOST="evil.example")
r = spoofed_host.get("/")
check(61, "WAF вырезает X-Forwarded-Host без 500",
      r.status_code == 200, f"HTTP {r.status_code}")

with override_settings(TRUST_PROXY_HEADERS=True):
    cf_request = rf.get("/", REMOTE_ADDR="172.64.200.5",
                        HTTP_CF_CONNECTING_IP="198.51.100.77")
    cf_ip = client_ip(cf_request)
check(62, "CF-Connecting-IP даёт реального клиента",
      cf_ip == "198.51.100.77", cf_ip)
spoof_cf = rf.get("/", REMOTE_ADDR="203.0.113.5",
                  HTTP_CF_CONNECTING_IP="1.2.3.4")
check(63, "CF-Connecting-IP не доверяется напрямую",
      client_ip(spoof_cf) == "203.0.113.5", client_ip(spoof_cf))
reset_state()

# Регрессия 2026-12-15: устаревший CSRF-токен на кнопке «Выйти» не должен
# превращаться в 403 и бан владельца.
_stale = Client(REMOTE_ADDR=IP_PUBLIC, enforce_csrf_checks=True)
_stale.force_login(get_owner())
r = _stale.post("/account/admin-logout/")
check(64, "выход из панели с устаревшим CSRF не банит",
      r.status_code == 302 and not is_banned("ip", IP_PUBLIC),
      f"HTTP {r.status_code}")
reset_state()

_stale = Client(REMOTE_ADDR=IP_PUBLIC, enforce_csrf_checks=True)
_stale.force_login(get_owner())
r = _stale.post("/account/logout/")
check(65, "выход из кабинета с устаревшим CSRF не банит",
      r.status_code == 302 and not is_banned("ip", IP_PUBLIC),
      f"HTTP {r.status_code}")
reset_state()

# Регрессия 2026-12-15: Origin: null из iframe/встроенного браузера не должен
# банить при корректном CSRF-токене.
_null = Client(REMOTE_ADDR=IP_PUBLIC, enforce_csrf_checks=True)
_null.get("/account/login/")
_token = _null.session.get("_csrftoken", "")
r = _null.post("/account/login/",
               {"email": "x@example.com", "password": "wrong",
                "csrfmiddlewaretoken": _token},
               HTTP_ORIGIN="null")
check(66, "Origin: null с валидным токеном не банит",
      r.status_code != 403 and not is_banned("ip", IP_PUBLIC),
      f"HTTP {r.status_code}")
reset_state()

_null = Client(REMOTE_ADDR=IP_PUBLIC, enforce_csrf_checks=True)
r = _null.post("/account/login/",
               {"email": "x@example.com", "password": "wrong"},
               HTTP_ORIGIN="null")
check(67, "Origin: null без токена всё ещё отклоняется",
      r.status_code == 403, f"HTTP {r.status_code}")
reset_state()

# Ручные баны из панели: создание, снятие и защита от самоблокировки.
_panel, _owner = make_client("owner", IP_PUBLIC)
r = _panel.get("/control-tower-7f3a/bans/new/")
check(68, "форма ручного бана доступна владельцу",
      r.status_code == 200, f"HTTP {r.status_code}")
reset_state()

_panel, _owner = make_client("owner", IP_PUBLIC)
r = _panel.post("/control-tower-7f3a/bans/new/",
                {"scope": "ip", "value": "203.0.113.55",
                 "reason": "audit manual", "duration": "24"})
_row = SecurityBan.objects.filter(scope="ip").first()
check(69, "ручной бан IP создаётся и активен",
      r.status_code == 302 and _row is not None
      and bool(is_banned("ip", "203.0.113.55")),
      f"HTTP {r.status_code}, bans={SecurityBan.objects.count()}")
if _row is not None:
    r = _panel.post(f"/control-tower-7f3a/bans/{_row.pk}/unban/")
check(70, "созданный вручную бан снимается из панели",
      r.status_code == 302 and not is_banned("ip", "203.0.113.55"),
      f"HTTP {r.status_code}")
reset_state()

_panel, _owner = make_client("owner", IP_PUBLIC)
r = _panel.post("/control-tower-7f3a/bans/new/",
                {"scope": "ip", "value": IP_PUBLIC,
                 "reason": "self lock", "duration": "1"})
check(71, "самоблокировка владельца через форму запрещена",
      r.status_code == 200 and SecurityBan.objects.count() == 0
      and not is_banned("ip", IP_PUBLIC),
      f"HTTP {r.status_code}, bans={SecurityBan.objects.count()}")
reset_state()

# Двойное шифрование (enc:v3:) и обратная совместимость.
from core import crypto  # noqa: E402

_v3 = crypto.encrypt("двойная защита")
check(72, "новые поля шифруются двумя слоями (enc:v3)",
      str(_v3).startswith(crypto.PREFIX_V3) and crypto.decrypt(_v3) == "двойная защита",
      str(_v3)[:12])

try:
    crypto.decrypt(str(_v3)[:-4] + "AAAA")
    _tampered = True
except crypto.DecryptionError:
    _tampered = False
check(73, "подмена второго слоя шифрования ловится",
      not _tampered, f"tampered_ok={_tampered}")

with override_settings(DOUBLE_ENCRYPTION=False):
    _v2 = crypto.encrypt("старый формат")
check(74, "старые токены enc:v2 остаются читаемыми",
      str(_v2).startswith(crypto.PREFIX_V2) and crypto.decrypt(_v2) == "старый формат",
      str(_v2)[:12])
_upgraded = crypto.migrate_token(_v2)
check(75, "migrate_token обновляет v2 до двойного шифрования",
      str(_upgraded).startswith(crypto.PREFIX_V3)
      and crypto.decrypt(_upgraded) == "старый формат",
      str(_upgraded)[:12])

# Защита API.
_api = Client(REMOTE_ADDR=IP_PUBLIC, HTTP_SEC_FETCH_SITE="cross-site")
r = _api.get("/api/slots/")
check(76, "API блокирует cross-site запросы",
      r.status_code == 403, f"HTTP {r.status_code}")
reset_state()

with override_settings(API_RATE_LIMIT=1):
    _api = Client(REMOTE_ADDR=IP_PUBLIC)
    _first = _api.get("/api/slots/").status_code
    _second = _api.get("/api/slots/").status_code
check(77, "API rate limit работает",
      _first == 200 and _second == 429, f"{_first}/{_second}")
reset_state()

_api = Client(REMOTE_ADDR=IP_PUBLIC)
r = _api.post("/api/slots/", {})
check(78, "API принимает только безопасные методы",
      r.status_code == 405, f"HTTP {r.status_code}")
reset_state()

# Смена устройства завершает сессию, но не банит аккаунт администратора.
_fp = Client(REMOTE_ADDR=IP_PUBLIC, HTTP_USER_AGENT="DesktopBrowser/1.0")
_fp_owner = get_owner()
_fp.force_login(_fp_owner)
force_admin(_fp, _fp_owner)
_fp.get("/control-tower-7f3a/dashboard/")
r = _fp.get("/control-tower-7f3a/dashboard/", HTTP_USER_AGENT="PhoneBrowser/2.0")
check(79, "несовпадение отпечатка не банит аккаунт",
      r.status_code == 302 and not is_banned("ip", IP_PUBLIC),
      f"HTTP {r.status_code}, ip_banned={bool(is_banned('ip', IP_PUBLIC))}")
reset_state()

# Бан аккаунта по числовому id, когда email не индуцируется слепым индексом.
_panel, _owner = make_client("owner", IP_PUBLIC)
_victim = User.objects.create_user(email="id-ban@example.com", nickname="ID", password="Str0ng-Pass-123!")
r = _panel.post("/control-tower-7f3a/bans/new/",
                {"scope": "user", "value": f"id:{_victim.pk}",
                 "reason": "audit id", "duration": "1"})
_victim.refresh_from_db()
check(80, "бан по id: гостя работает",
      r.status_code == 302 and _victim.is_banned,
      f"HTTP {r.status_code}, banned={_victim.is_banned}")
_victim.delete()
reset_state()

# Забаненный видит причину блокировки.
_ip = "198.51.100.234"
from core.bans import ban  # noqa: E402

ban("ip", _ip, "942100: тестовый SQLi", request=None, permanent=False, hours=1)
_banned_client = Client(REMOTE_ADDR=_ip)
r = _banned_client.get("/")
_page = r.content.decode("utf-8", "replace")
check(81, "забаненному показывается причина",
      r.status_code == 403 and "942100" in _page and "Причина" in _page,
      f"HTTP {r.status_code}")
reset_state()

_blocked = User.objects.create_user(
    email="locked-audit@example.com", nickname="Locked",
    password="Str0ng-Pass-123!")
_blocked.is_banned = True
_blocked.ban_reason = "Тестовая причина блокировки аккаунта"
_blocked.save(update_fields=["is_banned", "ban_reason"])
r = Client(REMOTE_ADDR=IP_PUBLIC).post(
    "/account/login/",
    {"email": _blocked.email, "password": "Str0ng-Pass-123!"})
_page = r.content.decode("utf-8", "replace")
check(82, "при входе видна причина блокировки аккаунта",
      r.status_code == 403 and "Тестовая причина блокировки" in _page,
      f"HTTP {r.status_code}")
_blocked.delete()
reset_state()

# Не-атаки никогда не создают авто-бан, сколько раз их ни вызови.
from core.bans import ban_request as _ban_request  # noqa: E402

_req = rf.get("/", REMOTE_ADDR="198.51.100.244")
for _rid in ("MTLS", "CSRF", "ADMIN-FLOOD", "LOGIN-FLOOD", "TEST"):
    _ban_request(_req, _rid, "not an attack")
check(83, "не-атаки не создают авто-бан",
      not is_banned("ip", "198.51.100.244"),
      f"banned={bool(is_banned('ip', '198.51.100.244'))}")
reset_state()

# Две независимые сессии в одном браузере: кабинет и панель не перезаписывают
# друг друга при входе в другой аккаунт во второй вкладке.
_tabs = Client(REMOTE_ADDR=IP_PUBLIC)
_guest_a = User.objects.create_user(
    email="tab-a@example.com", nickname="TabA", password="Str0ng-Pass-123!")
_tabs.force_login(_guest_a)
_tabs_owner = get_owner()
force_admin(_tabs, _tabs_owner)
_r_guest = _tabs.get("/account/")
_r_admin = _tabs.get(PANEL + "dashboard/")
check(84, "один браузер: гость и администратор одновременно",
      _r_guest.status_code == 200 and _r_admin.status_code == 200,
      f"guest={_r_guest.status_code}, panel={_r_admin.status_code}")
reset_state()

_guest_b = User.objects.create_user(
    email="tab-b@example.com", nickname="TabB", password="Str0ng-Pass-123!")
_tabs.force_login(_guest_b)          # «вторая вкладка вошла в другой аккаунт»
_r_guest = _tabs.get("/account/")
_r_admin = _tabs.get(PANEL + "dashboard/")
check(85, "смена аккаунта в кабинете не ломает панель и не банит",
      _r_guest.status_code == 200 and _r_admin.status_code == 200
      and not is_banned("ip", IP_PUBLIC),
      f"guest={_r_guest.status_code}, panel={_r_admin.status_code}")
_guest_a.delete()
_guest_b.delete()
reset_state()

_last_user = User.objects.create_user(
    email="last-account@example.com", nickname="LastUser",
    password="Str0ng-Pass-123!")
_last_client = Client(REMOTE_ADDR=IP_PUBLIC)
_r = _last_client.post("/account/login/",
                       {"email": _last_user.email, "password": "Str0ng-Pass-123!"})
_hint_client = Client(REMOTE_ADDR=IP_PUBLIC)
if settings.LAST_ACCOUNT_COOKIE in _last_client.cookies:
    _hint_client.cookies[settings.LAST_ACCOUNT_COOKIE] = (
        _last_client.cookies[settings.LAST_ACCOUNT_COOKIE])
_page = _hint_client.get("/account/login/").content.decode("utf-8", "replace")
check(86, "система помнит последний аккаунт и показывает подсказку",
      _r.status_code == 302 and settings.LAST_ACCOUNT_COOKIE in _last_client.cookies
      and "LastUser" in _page,
      f"HTTP {_r.status_code}, cookie={settings.LAST_ACCOUNT_COOKIE in _last_client.cookies}")
_last_user.delete()
reset_state()

failed = [x for x in results if not x[2]]
print(f"\nИТОГО: {len(results) - len(failed)}/{len(results)} проверок пройдено")
if failed:
    print("Провалены:", ", ".join(str(x[0]) for x in failed))
    sys.exit(1)
