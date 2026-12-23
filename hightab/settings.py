"""
HIGHTAB settings.

Security posture
----------------
* Secrets, the master encryption key and the field key come from the
  environment (or the mounted secret volume) only.
* Personal data is protected with **envelope encryption**: a per-version data
  key (DEK) encrypts the field, the DEK itself is wrapped by a master key
  (KEK) held in Vault/KMS/a 0600 file. See ``core/crypto.py``.
* The database connection runs over TLS (sslmode=verify-full when possible).
* All traffic must be HTTPS (HSTS with includeSubDomains + preload).
* Passwords are hashed with **Argon2id**; bcrypt/PBKDF2 remain only as
  verification fallbacks for legacy rows.
* Sessions are bound to the device, rotated on privilege change, and revoked
  globally when the password changes.
* A nonce-based CSP, HSTS, COOP/COEP/CORP and SRI are applied to every response.
"""
import os
from pathlib import Path

from hightab.env import load_env

BASE_DIR = Path(__file__).resolve().parent.parent
load_env(BASE_DIR / ".env")

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def env(key: str, default: str | None = None) -> str | None:
    value = os.environ.get(key, default)
    return value


def env_bool(key: str, default: bool = False) -> bool:
    return str(os.environ.get(key, str(default))).lower() in {"1", "true", "yes", "on"}


def env_list(key: str, default: str = "") -> list[str]:
    raw = os.environ.get(key, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def env_int(key: str, default: int) -> int:
    """Целое из окружения; мусор в переменной не должен ронять приложение."""
    raw = os.environ.get(key, "")
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# core
# --------------------------------------------------------------------------
SECRET_KEY = env("DJANGO_SECRET_KEY", "")
if not SECRET_KEY:
    if env_bool("DEBUG", True):
        SECRET_KEY = "dev-only-insecure-secret-key-change-me-please-0123456789"
    else:
        raise RuntimeError("DJANGO_SECRET_KEY must be set in production")

DEBUG = env_bool("DEBUG", True)

ALLOWED_HOSTS = env_list("ALLOWED_HOSTS", "*" if DEBUG else "localhost,127.0.0.1")
# Django caches the parsed trusted-origin set on the CsrfViewMiddleware
# instance, so it has to be complete *before* the first request — a middleware
# cannot add origins per request. Wildcard sub-domain entries cover every host
# the hosting gateway can hand out, and the proxy scheme is forced to https.
CSRF_TRUSTED_ORIGINS = env_list(
    "CSRF_TRUSTED_ORIGINS",
    "http://localhost:8000,http://127.0.0.1:8000" if DEBUG else "",
)
CSRF_TRUSTED_ORIGINS += [
    "https://*.workbuddy.host",
    "https://*.workbuddy.link",
    "https://*.workbuddy.site",
    "https://*.workbuddy.app",
]
if DEBUG:
    CSRF_TRUSTED_ORIGINS += ["https://localhost:8443", "https://127.0.0.1:8443"]
CSRF_TRUSTED_ORIGINS = list(dict.fromkeys(CSRF_TRUSTED_ORIGINS))

# Канонический публичный адрес. Объявлен в render.yaml, но раньше в коде не
# использовался — из-за этого security.txt отдавал заглушку example.com.
# Значение задаётся один раз при деплое; здесь только нормализация.
PUBLIC_HOST = env("PUBLIC_HOST", "").strip().rstrip("/")
PUBLIC_URL = f"https://{PUBLIC_HOST}" if PUBLIC_HOST else ""
# Токен подтверждения владения доменом (/.well-known/cyberpassport-verification.txt).
# Задаётся при прохождении проверки CyberPassport на конкретном домене.
CYBERPASSPORT_VERIFICATION = (env("CYBERPASSPORT_VERIFICATION", "") or "").strip()

# The container always runs behind a TLS-terminating reverse proxy.
USE_X_FORWARDED_HOST = True
USE_X_FORWARDED_PORT = True

# Which hop may append X-Forwarded-For.  A client can forge that header, so
# client_ip() walks from the right and ignores proxy-owned hops.  Set
# TRUST_PROXY_HEADERS=True only when the edge is a public address that cannot
# be listed in TRUSTED_PROXY_CIDRS.
TRUST_PROXY_HEADERS = env_bool("TRUST_PROXY_HEADERS", False)
TRUSTED_PROXY_CIDRS = env_list("TRUSTED_PROXY_CIDRS", "")

# App ID of the reserved WorkBuddy share domain (set at deploy time)
APP_ID = env("WB_APP_ID", "")

# Domains the published app can be reached on. Kept as suffixes so any
# sub-domain handed out by the hosting gateway is accepted (ALLOWED_HOSTS
# already contains "*" in that case; this list only feeds CSRF_TRUSTED_ORIGINS).
SHARE_DOMAIN_SUFFIXES = (".workbuddy.host", ".workbuddy.link", ".workbuddy.site", ".workbuddy.app")

if APP_ID:
    for _host in (f"{APP_ID}.workbuddy.link", f"{APP_ID}.workbuddy.site"):
        if _host not in ALLOWED_HOSTS:
            ALLOWED_HOSTS.append(_host)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
    "core",
    "accounts",
    "club",
]

MIDDLEWARE = [
    # Liveness probe Host normalisation must be absolutely first.
    "core.middleware.HealthHostMiddleware",
    # must run before CsrfViewMiddleware so the proxied origin is trusted
    "core.middleware.ProxyOriginMiddleware",
    # Ban gate, hostile-path trap and flood control run before anything costly.
    "core.middleware.BanGateMiddleware",
    "core.middleware.HostGuardMiddleware",
    "core.middleware.MTLSGateMiddleware",
    # WAF / request sanitising runs as early as possible
    "core.middleware.WAFMiddleware",
    # JSON API endpoints: rate limit, cross-site and key guards
    "core.middleware.APIGuardMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "core.sessions.DualSessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    # CSRF failures are attacks too — this subclass bans the caller.
    "core.middleware.BanningCsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # session hardening: fingerprint binding + rotation on privilege change
    "core.middleware.SessionHardeningMiddleware",
    # second ban check, now that request.user exists
    "core.middleware.BannedUserGateMiddleware",
    # Was defined for a long time but never registered: IP allowlist, panel
    # request limits and write limits were dead code.
    "core.middleware.AdminGateMiddleware",
    # sets the CSP nonce for this request (must run before the headers one)
    "core.middleware.CSPNonceMiddleware",
    "core.middleware.SecurityHeadersMiddleware",
    "core.middleware.ShareLinkMiddleware",
    # keep the share code out of Django admin's query parsing
    "core.middleware.AdminQueryCleanMiddleware",
]

ROOT_URLCONF = "hightab.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "core.context_processors.site_context",
                "core.context_processors.last_account",
                "core.context_processors.panel_context",
            ],
            # SRI: {% sri 'js/site.js' %} available in every template without
            # repeating {% load sri %}; hashes local static assets at runtime.
            "builtins": ["core.templatetags.sri"],
        },
    },
]

WSGI_APPLICATION = "hightab.wsgi.application"

# --------------------------------------------------------------------------
# database — Supabase / managed PostgreSQL over TLS
# --------------------------------------------------------------------------
DATABASE_URL = env("DATABASE_URL") or env("SUPABASE_DB_URL")


def _normalise_db_url(raw: str) -> str:
    """
    Accept the connection strings Supabase's dashboard hands out verbatim.

    The copy button sometimes produces ``...@//host/:6543/postgres`` (a doubled
    slash after ``@`` and a stray slash before the port). Both make
    ``urlparse`` return an empty hostname, so they are cleaned up here.
    """
    raw = (raw or "").strip()
    if not raw:
        return raw
    raw = raw.replace("@//", "@").replace("@/", "@")
    # host/:PORT -> host:PORT
    import re as _re

    raw = _re.sub(r"(?<=[\w.\-])/:(\d+)", r":\1", raw)
    return raw


DATABASE_URL = _normalise_db_url(DATABASE_URL)

# A connection string still carrying Supabase's copy-paste placeholder
# ("[YOUR-DATABASE-PASSWORD]") can never authenticate. Ignoring it keeps the
# site online instead of crash-looping on boot; the log line below is the only
# hint an operator needs.
if DATABASE_URL and (
    "[YOUR-DATABASE-PASSWORD]" in DATABASE_URL
    or "[YOUR-PASSWORD]" in DATABASE_URL
    or DATABASE_URL.rstrip("/").endswith(":@")
):
    import logging as _logging

    _logging.getLogger("hightab").error(
        "DATABASE_URL содержит заглушку вместо пароля — использую SQLite. "
        "Подставьте настоящий пароль БД, иначе онлайн-база не подключится."
    )
    DATABASE_URL = ""

if DATABASE_URL and not DATABASE_URL.startswith("sqlite"):
    import urllib.parse as up

    url = up.urlparse(DATABASE_URL)

    # Supabase's pooler serves a certificate issued by its own private CA
    # ("Supabase Root 2021 CA"), which is not in the public trust store — so
    # ``sslmode=verify-full`` fails unless that root is supplied explicitly.
    # We ship the chain in ``var/supabase-ca.crt`` and hand it to libpq via
    # ``sslrootcert``. Without the file we fall back to ``require``: the
    # transport is still encrypted, it just is not authenticated.
    _ca_candidates = [
        env("DB_SSLROOTCERT", ""),
        str(BASE_DIR / "certs" / "supabase-ca.crt"),
        str(BASE_DIR / "var" / "supabase-ca.crt"),
        "/etc/ssl/certs/ca-certificates.crt",
    ]
    _ca_file = next((p for p in _ca_candidates if p and Path(p).is_file()), "")

    _db_options = {
        "connect_timeout": 10,
    }
    if _ca_file:
        _db_options["sslmode"] = env("DB_SSLMODE", "verify-full")
        _db_options["sslrootcert"] = _ca_file
    else:
        _db_options["sslmode"] = env("DB_SSLMODE", "require")

    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": url.path.lstrip("/") or "postgres",
            "USER": up.unquote(url.username or "postgres"),
            "PASSWORD": up.unquote(url.password or ""),
            "HOST": url.hostname or "localhost",
            # 6543 = transaction pooler: fast for requests, but it does not
            # support prepared statements / advisory locks that migrations and
            # the ORM rely on. 5432 (session pooler) is used for the portless
            # default; a URL pointing at 6543 is honoured as given.
            "PORT": str(url.port or 5432),
            "CONN_MAX_AGE": 60,
            "OPTIONS": _db_options,
        }
    }
elif DATABASE_URL:
    # sqlite:///... is accepted only for local/CI throwaway runs; production
    # always points DATABASE_URL at the Supabase Postgres session pooler.
    import urllib.parse as up

    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / (up.urlparse(DATABASE_URL).path.lstrip("/") or "ci.sqlite3"),
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --------------------------------------------------------------------------
# cache — shared between gunicorn workers
# --------------------------------------------------------------------------
# Счётчики лимитов и прочие короткоживущие данные должны быть видны всем
# воркерам, иначе лимит умножается на их число (в проде три) и обнуляется
# при перезапуске. По умолчанию LocMemCache живёт внутри процесса — для
# одного контейнера это неверно, поэтому берём таблицу в той же базе.
#
# Таблица создаётся миграцией: ``manage.py createcachetable``. Она уже
# вызывается в ``entrypoint.sh`` перед стартом, поэтому деплой ничего
# дополнительно не требует.
#
# При появлении Redis достаточно поставить ``CACHE_URL=redis://...`` —
# интерфейс ``core.ratelimit`` от бэкенда не зависит.
CACHE_URL = env("CACHE_URL", "")
if CACHE_URL.startswith("redis://") or CACHE_URL.startswith("rediss://"):
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": CACHE_URL,
            "KEY_PREFIX": "hightab",
        }
    }
else:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.db.DatabaseCache",
            "LOCATION": "django_cache",
            "KEY_PREFIX": "hightab",
            "TIMEOUT": 300,
            "OPTIONS": {"MAX_ENTRIES": 5000},
        }
    }

# --------------------------------------------------------------------------
# authentication
# --------------------------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    # Свои правила: комбинации классов символов и запрет повторов. Встроенные
    # валидаторы Django не проверяют ни то, ни другое.
    {"NAME": "core.validators.ComplexityValidator"},
    {"NAME": "core.validators.RepeatedCharsValidator"},
    {"NAME": "core.validators.PasswordReuseValidator"},
]

# Сколько устройств может быть залогинено одновременно. Пятая сессия
# вытесняет самую старую — так утёкший токен не живёт рядом с настоящим
# пользователем бесконечно.
MAX_CONCURRENT_SESSIONS = env_int("MAX_CONCURRENT_SESSIONS", 5)

# Абсолютный срок жизни сессии независимо от активности. Скользящее окно
# (SESSION_COOKIE_AGE) продлевается каждым запросом, поэтому без потолка
# украденная сессия живёт, пока ей пользуются.
SESSION_ABSOLUTE_MAX_AGE = env_int("SESSION_ABSOLUTE_MAX_AGE", 12 * 60 * 60)

# Для администраторов потолок короче: у сотрудника сессия — это доступ к
# деньгам и персональным данным гостей, а не к своему профилю. Google держит
# админские сессии в разы короче пользовательских по той же причине.
STAFF_SESSION_ABSOLUTE_MAX_AGE = env_int(
    "STAFF_SESSION_ABSOLUTE_MAX_AGE", 4 * 60 * 60
)

# Ключ для HMAC в истории паролей. Пусто → SECRET_KEY.
PASSWORD_HISTORY_KEY = env("PASSWORD_HISTORY_KEY", "")

# Окно «свежей» аутентификации для опасных действий (выгрузка данных, смена
# ролей). Пятнадцати минут достаточно, чтобы не мешать работе, и мало, чтобы
# успеть воспользоваться забытой открытой вкладкой.
STEPUP_MAX_AGE = env_int("STEPUP_MAX_AGE", 15 * 60)

# Лимит на изменяющие запросы в панели: 120 действий в минуту с одного IP.
ADMIN_WRITE_RATE_LIMIT = env_int("ADMIN_WRITE_RATE_LIMIT", 120)

AUTHENTICATION_BACKENDS = ["accounts.backends.EmailBackend"]

LOGIN_URL = "/account/login/"
LOGIN_REDIRECT_URL = "/account/"
LOGOUT_REDIRECT_URL = "/"

# --------------------------------------------------------------------------
# cookies — __Host- prefix + strict flags
# --------------------------------------------------------------------------
# The __Host- prefix (RFC 6265bis) is only honoured by the browser when:
#   * the name starts with __Host-
#   * Secure is set
#   * Path is exactly "/"
#   * there is no Domain attribute
# That combination makes it impossible for a sibling host to set or overwrite
# the cookie — a cheap, browser-enforced defence against session fixation.
#
# The prefix has a hard requirement: a browser only stores a ``__Host-``
# cookie over HTTPS. On a preview/plain-HTTP origin that silently drops the
# session and nobody can log in. COOKIE_PREFIX_MODE=auto (the default) keeps
# the hardened names in production and falls back to the plain names whenever
# the deployment is not served over TLS.
_COOKIE_PREFIX_MODE = env("COOKIE_PREFIX_MODE", "auto").lower()
# The hosting gateway terminates TLS and forwards X-Forwarded-Proto=https, so
# the scheme test below is the honest one for a deployed instance.
_IS_HTTPS_DEPLOY = (not DEBUG) and env_bool(
    "SECURE_SSL_REDIRECT", env_bool("BEHIND_TLS_PROXY", True)
)
if _COOKIE_PREFIX_MODE == "always":
    _COOKIE_HOST_PREFIX = True
elif _COOKIE_PREFIX_MODE == "never":
    _COOKIE_HOST_PREFIX = False
else:  # auto
    _COOKIE_HOST_PREFIX = _IS_HTTPS_DEPLOY

_COOKIE_PREFIX = "__Host-" if _COOKIE_HOST_PREFIX else ""

SESSION_COOKIE_NAME = f"{_COOKIE_PREFIX}hightab_sid"
# The operator panel keeps its own session: two tabs on the same device can
# then stay signed into different accounts without overwriting each other.
ADMIN_SESSION_COOKIE_NAME = f"{_COOKIE_PREFIX}hightab_admin_sid"
LAST_ACCOUNT_COOKIE = f"{_COOKIE_PREFIX}hightab_last"
SESSION_COOKIE_PATH = "/"
SESSION_COOKIE_DOMAIN = None
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = _COOKIE_HOST_PREFIX
SESSION_COOKIE_SAMESITE = "Strict"
SESSION_COOKIE_AGE = 60 * 60 * 8
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

CSRF_COOKIE_NAME = f"{_COOKIE_PREFIX}hightab_csrftoken"
CSRF_COOKIE_PATH = "/"
CSRF_COOKIE_DOMAIN = None
# The CSRF token lives in the server-side session, not in a cookie readable
# by JavaScript.  Templates take it from {{ csrf_token }} / the <meta> tag,
# so no client code needs a cookie — removing it also removes an XSS payoff.
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = _COOKIE_HOST_PREFIX
CSRF_COOKIE_SAMESITE = "Strict"
CSRF_USE_SESSIONS = True

# rotate the session id whenever the privilege level changes
SESSION_SAVE_EVERY_REQUEST = False
SESSION_ENGINE = "django.contrib.sessions.backends.db"

# --------------------------------------------------------------------------
# session hardening (device fingerprint + global revocation)
# --------------------------------------------------------------------------
SESSION_BIND_DEVICE = env_bool("SESSION_BIND_DEVICE", True)
# Mismatch terminates the session; banning the account here used to lock the
# owner out when they opened the panel from a phone. Opt-in, IP-only, temporary.
BAN_ON_SESSION_MISMATCH = env_bool("BAN_ON_SESSION_MISMATCH", False)
SESSION_FINGERPRINT_FIELDS = ("user_agent_hash", "accept_language", "ip_octet")
SESSION_REVOKE_ON_PASSWORD_CHANGE = env_bool("SESSION_REVOKE_ON_PASSWORD_CHANGE", True)

# --------------------------------------------------------------------------
# password hashing — Argon2id primary, bcrypt/PBKDF2 as verification fallbacks
# --------------------------------------------------------------------------
try:  # pragma: no cover - depends on the installed wheels
    import argon2  # noqa: F401

    _HAS_ARGON2 = True
except ImportError:  # pragma: no cover
    _HAS_ARGON2 = False

if _HAS_ARGON2:
    PASSWORD_HASHERS = [
        "core.hashers.Argon2idPasswordHasher",
        # legacy verification only — Django re-hashes to Argon2id on next login
        "core.hashers.BcryptSHA256PasswordHasher",
        "core.hashers.PBKDF2PasswordHasher",
    ]
else:  # pragma: no cover
    PASSWORD_HASHERS = [
        "core.hashers.BcryptSHA256PasswordHasher",
        "core.hashers.ScryptPasswordHasher",
        "core.hashers.PBKDF2PasswordHasher",
    ]

# --------------------------------------------------------------------------
# envelope encryption (see core/crypto.py)
# --------------------------------------------------------------------------
# KEY_PROVIDER: env | vault | kms | file
KEY_PROVIDER = env("KEY_PROVIDER", "file")
MASTER_ENCRYPTION_KEY = env("MASTER_ENCRYPTION_KEY", "")
MASTER_KEY_FILE = env("MASTER_KEY_FILE", str(BASE_DIR / "var" / "master.key"))
KEYRING_CACHE_FILE = env("KEYRING_CACHE_FILE", str(BASE_DIR / "var" / "keyring.json"))

# rotate the DEK automatically after N writes (0 disables auto-rotation)
KEY_ROTATION_INTERVAL = int(env("KEY_ROTATION_INTERVAL", "0") or 0)
# rotate the DEK at most once per this many seconds
KEY_ROTATION_MAX_AGE = int(env("KEY_ROTATION_MAX_AGE", "2592000") or 2592000)

# --------------------------------------------------------------------------
# multi-factor authentication
# --------------------------------------------------------------------------
# TOTP (RFC 6238) — required for staff accounts
MFA_REQUIRED_FOR_STAFF = env_bool("MFA_REQUIRED_FOR_STAFF", True)
TOTP_ISSUER = env("TOTP_ISSUER", "HIGHTAB")
TOTP_VALID_WINDOW = int(env("TOTP_VALID_WINDOW", "1") or 1)
RECOVERY_CODE_COUNT = 10

# Passkeys / WebAuthn (FIDO2)
WEBAUTHN_RP_ID = env("WEBAUTHN_RP_ID", "")
WEBAUTHN_RP_NAME = env("WEBAUTHN_RP_NAME", "HIGHTAB")
WEBAUTHN_ORIGIN = env("WEBAUTHN_ORIGIN", "")
WEBAUTHN_TIMEOUT_MS = int(env("WEBAUTHN_TIMEOUT_MS", "60000") or 60000)
# "required" means the authenticator must confirm the human (PIN/biometrics),
# not merely be present.  There are no passkeys in the production DB yet, so
# tightening this now cannot invalidate an existing credential.
WEBAUTHN_USER_VERIFICATION = env("WEBAUTHN_USER_VERIFICATION", "required")
WEBAUTHN_RESIDENT_KEY = env("WEBAUTHN_RESIDENT_KEY", "required")
WEBAUTHN_ATTESTATION = env("WEBAUTHN_ATTESTATION", "none")

# --------------------------------------------------------------------------
# breached-password check (Have I Been Pwned, k-anonymity API)
# --------------------------------------------------------------------------
HIBP_ENABLED = env_bool("HIBP_ENABLED", True)
HIBP_API_URL = env("HIBP_API_URL", "https://api.pwnedpasswords.com/range/")
HIBP_TIMEOUT = float(env("HIBP_TIMEOUT", "3") or 3)
# never block a login on a network hiccup — only a definite hit rejects
HIBP_FAIL_OPEN = env_bool("HIBP_FAIL_OPEN", True)

# --------------------------------------------------------------------------
# WAF (OWASP Core Rule Set subset)
# --------------------------------------------------------------------------
WAF_ENABLED = env_bool("WAF_ENABLED", True)
WAF_BLOCKED_USER_AGENTS = env_list(
    "WAF_BLOCKED_USER_AGENTS",
    "sqlmap,nikto,nmap,masscan,zgrab,dirbuster,gobuster,havij,python-requests",
)
WAF_MAX_URL_LENGTH = int(env("WAF_MAX_URL_LENGTH", "2048") or 2048)
WAF_MAX_BODY_LENGTH = int(env("WAF_MAX_BODY_LENGTH", "1048576") or 1048576)

# --------------------------------------------------------------------------
# rate limiting
# --------------------------------------------------------------------------
RATE_LIMIT_LOGIN = int(env("RATE_LIMIT_LOGIN", "10") or 10)
RATE_LIMIT_REGISTER = int(env("RATE_LIMIT_REGISTER", "5") or 5)
RATE_LIMIT_BOOKING = int(env("RATE_LIMIT_BOOKING", "8") or 8)
RATE_LIMIT_CONTACT = int(env("RATE_LIMIT_CONTACT", "4") or 4)
RATE_LIMIT_ADMIN_LOGIN = int(env("RATE_LIMIT_ADMIN_LOGIN", "5") or 5)
RATE_LIMIT_WINDOW = int(env("RATE_LIMIT_WINDOW", "600") or 600)
# per-subnet limits (CIDR blocks)
RATE_LIMIT_SUBNET = int(env("RATE_LIMIT_SUBNET", "50") or 50)

# Volumetric / application-layer DoS.  These are deliberately above any
# legitimate browsing pattern and shared by all workers (see CACHES).
RATE_LIMIT_GLOBAL_IP = env_int("RATE_LIMIT_GLOBAL_IP", 300)
RATE_LIMIT_GLOBAL_SUBNET = env_int("RATE_LIMIT_GLOBAL_SUBNET", 1200)
# 40 missing pages per minute is a directory scanner, not a broken link.
SCANNER_404_LIMIT = env_int("SCANNER_404_LIMIT", 40)

# --------------------------------------------------------------------------
# instant bans
# --------------------------------------------------------------------------
# Every detected attack (WAF signature, honeypot, scanner, hostile method,
# bad Host, forged CSRF, session hijack) bans the caller immediately.
BAN_ENABLED = env_bool("BAN_ENABLED", True)
BAN_ON_WAF = env_bool("BAN_ON_WAF", True)
BAN_SUBNET_ON_ATTACK = env_bool("BAN_SUBNET_ON_ATTACK", True)
BAN_SUBNET_HOURS = env_int("BAN_SUBNET_HOURS", 24)
# Failed logins are different: ordinary typos must not permanently lock a
# guest out.  Escalate instead — temporary after N, permanent after M.
AUTH_FAIL_TEMP_BAN = env_int("AUTH_FAIL_TEMP_BAN", 5)
AUTH_FAIL_PERMANENT_BAN = env_int("AUTH_FAIL_PERMANENT_BAN", 12)

# --------------------------------------------------------------------------
# mutual TLS (optional, for deployments behind a cert-verifying proxy)
# --------------------------------------------------------------------------
# The proxy must overwrite these headers itself; a client-supplied copy must
# never reach the application.  Off by default so a misconfigured proxy
# cannot lock everybody out of the site.
MTLS_REQUIRED = env_bool("MTLS_REQUIRED", False)
MTLS_PROTECTED_PREFIXES = env_list("MTLS_PROTECTED_PREFIXES", "")
MTLS_VERIFY_HEADER = env("MTLS_VERIFY_HEADER", "HTTP_X_CLIENT_VERIFY")
MTLS_FINGERPRINT_HEADER = env("MTLS_FINGERPRINT_HEADER", "HTTP_X_CLIENT_CERT_FINGERPRINT")
MTLS_ALLOWED_FINGERPRINTS = env_list("MTLS_ALLOWED_FINGERPRINTS", "")

# --------------------------------------------------------------------------
# outbound request guard (SSRF)
# --------------------------------------------------------------------------
OUTBOUND_ALLOWLIST = env_list("OUTBOUND_ALLOWLIST", "")
OUTBOUND_TIMEOUT = float(env("OUTBOUND_TIMEOUT", "5") or 5)

# --------------------------------------------------------------------------
# file uploads
# --------------------------------------------------------------------------
UPLOAD_MAX_BYTES = int(env("UPLOAD_MAX_BYTES", str(5 * 1024 * 1024)) or 5242880)
UPLOAD_ALLOWED_MIME = env_list(
    "UPLOAD_ALLOWED_MIME",
    "image/jpeg,image/png,image/webp,image/gif",
)
UPLOAD_STORAGE_DIR = env("UPLOAD_STORAGE_DIR", str(BASE_DIR / "var" / "uploads"))
# uploaded files are served from a separate, script-less location
UPLOAD_SERVED_HOST = env("UPLOAD_SERVED_HOST", "")

# --------------------------------------------------------------------------
# legacy field key — kept only so pre-rebrand rows stay readable
# --------------------------------------------------------------------------
FIELD_ENCRYPTION_KEY = env("FIELD_ENCRYPTION_KEY", "")
if not FIELD_ENCRYPTION_KEY and DEBUG:
    # deterministic dev key so local restarts can read their own data
    FIELD_ENCRYPTION_KEY = "dev-field-key-do-not-use-in-production-32b"

# Two independent AES-256-GCM layers for every encrypted field (enc:v3:).
# Existing v1/v2 rows remain readable and are upgraded when next saved.
DOUBLE_ENCRYPTION = env_bool("DOUBLE_ENCRYPTION", True)

# --- API hardening ---------------------------------------------------------
API_PREFIXES = tuple(p.strip() for p in env_list("API_PREFIXES", "/api/") if p.strip())
API_RATE_LIMIT = env_int("API_RATE_LIMIT", 60)          # requests/minute per IP
API_ALLOW_CROSS_SITE = env_bool("API_ALLOW_CROSS_SITE", False)
# Optional shared-secret keys; when set, every API call needs X-API-Key.
API_KEYS = tuple(k.strip() for k in env_list("API_KEYS", "") if k.strip())

# --------------------------------------------------------------------------
# internationalisation
# --------------------------------------------------------------------------
LANGUAGE_CODE = "ru-ru"
TIME_ZONE = "Europe/Minsk"
USE_I18N = True
USE_TZ = True

# --------------------------------------------------------------------------
# static files
# --------------------------------------------------------------------------
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]

# Manifest hashing gives long-lived cache busting, but it needs a manifest
# built by `collectstatic` first — without one every {% static %} tag raises
# "Missing staticfiles manifest entry". Preview deployments skip that step, so
# the backend is selectable: STATICFILES_MANIFEST=False falls back to plain
# hashing-free serving (DEBUG + StaticFilesHandler already serves from disk).
_USE_MANIFEST = env_bool("STATICFILES_MANIFEST", not DEBUG)
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {
        "BACKEND": (
            "whitenoise.storage.CompressedManifestStaticFilesStorage"
            if _USE_MANIFEST
            else "whitenoise.storage.CompressedStaticFilesStorage"
        )
    },
}

# --------------------------------------------------------------------------
# email / misc
# --------------------------------------------------------------------------
SUPPORT_EMAIL = env("SUPPORT_EMAIL", "vladdrobov42@gmail.com")
SUPPORT_PHONE = env("SUPPORT_PHONE", "+375256600092")
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", SUPPORT_EMAIL)

MESSAGE_STORAGE = "django.contrib.messages.storage.session.SessionStorage"

# auth.W004: ``email`` is not a plain unique column on purpose — uniqueness is
# enforced by the keyed blind index (``email_index``, unique=True) so the
# address itself is never stored in the clear. Lookups always go through
# UserManager.get_by_email(), which hashes the input with the same HMAC.
# auth.W004: see the note above (blind index).
# security.W003: Django looks for the literal string
# "django.middleware.csrf.CsrfViewMiddleware".  We use
# core.middleware.BanningCsrfViewMiddleware, which subclasses it and adds an
# instant ban on rejection — coverage is strictly stronger, not weaker.
SILENCED_SYSTEM_CHECKS = ["auth.W004", "security.W003"]

# --------------------------------------------------------------------------
# security headers / transport
# --------------------------------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True
# No analytics or third-party integrations need the URL; sending no Referer
# at all also stops internal paths leaking to linked external sites.
SECURE_REFERRER_POLICY = "no-referrer"
SECURE_BROWSER_XSS_FILTER = True
X_FRAME_OPTIONS = "DENY"
# Behind the hosting proxy TLS is already terminated, so a hard redirect would
# cause a loop when X-Forwarded-Proto is missing. Enabled explicitly in prod.
# Redirect plain HTTP to HTTPS in production. The proxy header below tells
# Django the original scheme, so this does not loop behind a TLS-terminating
# gateway. Disabled in DEBUG so `runserver` stays reachable over http.
#
# SECURE_SSL_REDIRECT and COOKIE_PREFIX_MODE are one switch on purpose: a
# ``__Host-`` cookie is only stored over HTTPS, so turning on either without
# the other produces a site where logging in silently does nothing.
SECURE_SSL_REDIRECT = env_bool("SECURE_SSL_REDIRECT", _IS_HTTPS_DEPLOY)
if not _IS_HTTPS_DEPLOY and _COOKIE_HOST_PREFIX:
    # An explicit COOKIE_PREFIX_MODE=always without TLS would break sign-in.
    # Keep the intent (hardened names) but let the browser actually store them.
    import logging as _logging

    _logging.getLogger("hightab").warning(
        "COOKIE_PREFIX_MODE=always без TLS: куки __Host- не сохранятся. "
        "Включите SECURE_SSL_REDIRECT или используйте COOKIE_PREFIX_MODE=never."
    )
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
# HSTS with includeSubDomains + preload, as required. The preload list needs
# the domain to be registered at hstspreload.org; the headers are sent anyway
# so a domain that opts in later is already covered.
SECURE_HSTS_SECONDS = 0 if DEBUG else 60 * 60 * 24 * 365 * 2
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_HSTS_PRELOAD = not DEBUG
SECURE_HSTS_PRELOAD_TEMPLATE = "hightab"

# Cross-origin isolation. COEP requires the page to load every subresource with
# CORP/CORS — our assets are all same-origin, so this is safe to enable.
CROSS_ORIGIN_OPENER_POLICY = "same-origin"
CROSS_ORIGIN_EMBEDDER_POLICY = "require-corp"
CROSS_ORIGIN_RESOURCE_POLICY = "same-origin"

# Permissions Policy — deny everything we do not use.
PERMISSIONS_POLICY = (
    "accelerometer=(), autoplay=(), camera=(), display-capture=(), "
    "encrypted-media=(), fullscreen=(self), geolocation=(), gyroscope=(), "
    "magnetometer=(), microphone=(), midi=(), payment=(), "
    "picture-in-picture=(), publickey-credentials-get=(self), "
    "screen-wake-lock=(), usb=(), xr-spatial-tracking=()"
)

# Content-Security-Policy is built per request in core/middleware.py so that a
# fresh nonce can be embedded. The base policy lives here.
CSP_BASE_DIRECTIVES = {
    "default-src": ["'self'"],
    "base-uri": ["'none'"],
    "object-src": ["'none'"],
    "frame-ancestors": ["'none'"],
    "form-action": ["'self'"],
    # CyberPassport / Weedooo Web SDK: подтверждение установки на домене.
    # Скрипт подключён с SRI sha384, crossorigin=anonymous, defer и не трогает
    # cookie/формы; допуск только на этот конкретный источник, не на wildcard.
    "script-src": ["'self'", "https://weedooo.ru"],
    "style-src": ["'self'", "https://fonts.googleapis.com"],
    # Инлайновые атрибуты style="..." не подпадают под nonce: CSP3 проверяет
    # их отдельным направлением style-src-attr. Без этого браузер молча
    # отбрасывает 100+ мелких правок в шаблонах панели (цвета, отступы,
    # сетка), и дизайн «рассыпается» только в проде. Script по-прежнему
    # разрешён только по nonce — style-атрибуты код не исполняют.
    "style-src-attr": ["'unsafe-inline'"],
    "font-src": ["'self'", "https://fonts.gstatic.com", "data:"],
    "img-src": ["'self'", "data:"],
    "connect-src": ["'self'", "https://weedooo.ru"],
    "manifest-src": ["'self'"],
    "worker-src": ["'self'"],
    "media-src": ["'self'"],
    # CSP Level 3: DOM XSS sinks (innerHTML, eval, insertAdjacentHTML, ...)
    # are blocked unless the code opts into a Trusted Type. All site JS uses
    # textContent / createElement / DocumentFragment exclusively.
    "require-trusted-types-for": [],
    "trusted-types": [],
    "upgrade-insecure-requests": [],
}
# Only enabled when the page really is served over HTTPS; a browser would
# otherwise refuse the 'upgrade-insecure-requests' directive on http://.
CSP_ENABLE_UPGRADE = not DEBUG

# 2FA for the admin panel is mandatory. Behaviour is unchanged by this flag
# alone — MFA_REQUIRED_FOR_STAFF already forces it — but making it explicit
# means the security checklist reflects reality instead of a default.
ADMIN_REQUIRE_TOTP = env_bool("ADMIN_REQUIRE_TOTP", True)

# Непредсказуемый префикс панели. Один источник истины: его читают и urls.py,
# и robots.txt. Смысл не в секретности (путь всё равно виден в запросах), а в
# том, что автоматические сканеры /admin/ и /wp-admin/ не находят вход.
ADMIN_URL_PREFIX = env("ADMIN_URL_PREFIX", "control-tower-7f3a").strip("/")

# Контакт для сообщений об уязвимостях — уходит в /.well-known/security.txt
SECURITY_CONTACT = env("SECURITY_CONTACT", "")

# Optional IP allow-list for the panel (AdminGateMiddleware). Empty = no
# restriction, which is the only workable default on a platform whose egress
# addresses change. Fill it once the operator has a static IP:
#   ADMIN_IP_ALLOWLIST=203.0.113.7,198.51.100.0/24
ADMIN_IP_ALLOWLIST = [p for p in env_list("ADMIN_IP_ALLOWLIST", "") if p]

# brute-force protection
LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 15

# max simultaneous active bookings per user
MAX_ACTIVE_BOOKINGS = 3

# --------------------------------------------------------------------------
# audit log immutability — the DB rejects UPDATE/DELETE on the audit table
# --------------------------------------------------------------------------
AUDIT_LOG_IMMUTABLE = env_bool("AUDIT_LOG_IMMUTABLE", True)

# HMAC key for the audit hash chain. Empty → falls back to SECRET_KEY, which is
# already secret and already rotated per environment. Set a dedicated value if
# you want to rotate the log key without touching everything else.
AUDIT_CHAIN_KEY = env("AUDIT_CHAIN_KEY", "")

# --------------------------------------------------------------------------
# backup / retention
# --------------------------------------------------------------------------
BACKUP_DIR = env("BACKUP_DIR", str(BASE_DIR / "var" / "backups"))
BACKUP_RETENTION_DAYS = int(env("BACKUP_RETENTION_DAYS", "30") or 30)

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "simple": {"format": "{levelname} {asctime} {name} {message}", "style": "{"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "simple"},
    },
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {
        "django.security": {"handlers": ["console"], "level": "WARNING", "propagate": False},
        "hightab.crypto": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "hightab.waf": {"handlers": ["console"], "level": "WARNING", "propagate": False},
    },
}
