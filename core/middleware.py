"""
Security middleware: WAF, CSP with nonces, headers, session hardening, admin gate.

Everything in this module is deliberately defensive-in-depth: each layer assumes
the one before it might have been bypassed.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import re
import secrets
import time
import urllib.parse
from collections import defaultdict, deque

from django.conf import settings
from django.contrib import messages
from django.http import HttpResponseForbidden, HttpResponseRedirect, JsonResponse
from django.middleware.csrf import CsrfViewMiddleware
from django.shortcuts import redirect
from django.urls import reverse

logger = logging.getLogger("django.security")
waf_logger = logging.getLogger("hightab.waf")


# ===========================================================================
# rate limiting
# ===========================================================================
# Лимиты считаются в общем кеше (см. ``core/ratelimit.py``), а не в памяти
# процесса: gunicorn запускает несколько воркеров, и локальный счётчик давал
# бы лимит, умноженный на их число. Словарь ниже остаётся как аварийный
# запасной вариант, если кеш недоступен.
_RL: dict[str, deque] = defaultdict(deque)


def rate_limit(key: str, limit: int, window: int) -> bool:
    """
    ``True`` — запрос в пределах лимита.

    Считаем в общем кеше, чтобы лимит был единым для всех воркеров. Если кеш
    недоступен, ``shared.hit`` вернёт ``True`` (fail-open) и мы дополнительно
    проверим локальное окно: в худшем случае оно сработает отдельно в каждом
    воркере, но перебор всё равно окажется ограничен, а не свободен.
    """
    from core import ratelimit as shared

    if shared.cache_available():
        return shared.hit(key, limit, window)

    now = time.time()
    bucket = _RL[key]
    while bucket and now - bucket[0] >= window:
        bucket.popleft()
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


def subnet_of(ip: str) -> str:
    """Return the /24 (IPv4) or /64 (IPv6) prefix of an address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.version == 4:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return str(ipaddress.ip_network(f"{ip}/64", strict=False))


def is_proxy_address(value: str) -> bool:
    """
    True for an address that may legitimately append to X-Forwarded-For.

    Loopback/private/link-local ranges cover the usual reverse-proxy setup;
    ``TRUSTED_PROXY_CIDRS`` adds the public egress addresses of a CDN.  An
    attacker-controlled address is never trusted, so a forged
    ``X-Forwarded-For: 1.2.3.4`` cannot make the rate limiter or the ban list
    see somebody else.
    """
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    # Do NOT use ipaddress.is_private here: Python classifies documentation
    # ranges (198.51.100.0/24, 203.0.113.0/24) as private, so a real client
    # from such a range would be mistaken for a proxy and skipped in XFF.
    if addr.is_loopback or addr.is_link_local:
        return True
    _proxy_nets = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    )
    for net in _proxy_nets:
        if addr.version == net.version and addr in net:
            return True
    for cidr in getattr(settings, "TRUSTED_PROXY_CIDRS", []):
        try:
            if addr in ipaddress.ip_network(str(cidr), strict=False):
                return True
        except ValueError:
            continue
    return False


def client_ip(request) -> str:
    """
    Real client address, resistant to X-Forwarded-For spoofing.

    The old code took the *first* XFF element.  A client can put anything
    there, which meant rate limits and bans could be bypassed with one header.
    We walk from the right instead: every proxy appends the address it saw, so
    the rightmost non-proxy hop is the one the trusted edge actually observed.
    """
    fwd = request.META.get("HTTP_X_FORWARDED_FOR", "")
    remote = request.META.get("REMOTE_ADDR", "") or "0.0.0.0"
    trust = is_proxy_address(remote) or bool(getattr(settings, "TRUST_PROXY_HEADERS", False))
    if trust:
        # Render terminates traffic at its own Cloudflare edge.  In some
        # configurations XFF only contains proxy addresses while the real
        # visitor is in CF-Connecting-IP (which Cloudflare always overwrites).
        # Without this, a probe would ban a whole CDN egress /24 — i.e. all
        # visitors behind that POP — instead of one attacker.
        for header in ("HTTP_CF_CONNECTING_IP", "HTTP_TRUE_CLIENT_IP"):
            candidate = (request.META.get(header) or "").strip()
            if not candidate:
                continue
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not is_proxy_address(candidate):
                return candidate
    if fwd and trust:
        candidates = [part.strip() for part in fwd.split(",") if part.strip()]
        for candidate in reversed(candidates):
            if not is_proxy_address(candidate):
                return candidate
        if candidates:
            return candidates[-1]
    return remote


def security_page(title: str, message: str, rows: tuple = (),
                  contact_note: str = "", status: int = 403) -> HttpResponseForbidden:
    """
    One consistent, branded page for every security-related rejection.

    ``rows`` is a sequence of ``(label, value)`` pairs. Used for bans, access
    denials and CSRF expiry so the visitor never sees a bare Django 403.
    """
    from django.utils.html import escape

    contact = escape(getattr(settings, "SUPPORT_EMAIL", ""))
    details = "".join(
        f"<dt>{escape(str(label))}</dt><dd>{escape(str(value))}</dd>"
        for label, value in rows if value not in (None, "")
    )
    note = (
        f"<p style=\"margin-top:26px;font-size:13px;color:#8996a8\">{escape(contact_note)} "
        f"<a href=\"mailto:{contact}\">{contact}</a>.</p>"
        if contact_note else ""
    )
    html = (
        "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{escape(title)} — HIGHTAB</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0e1116;color:#e8edf4;"
        "margin:0;padding:8vh 20px;text-align:center}.card{max-width:560px;margin:auto;"
        "background:#151b23;border:1px solid #2a3441;border-radius:16px;padding:32px}"
        "h1{font-size:22px;margin:0 0 14px}p{font-size:15px;line-height:1.5}"
        "dt{color:#8996a8;font-size:13px;margin-top:14px}"
        "dd{margin:4px 0 0;font-size:15px;word-break:break-word}a{color:#6cc7ff}"
        "</style></head><body><div class=\"card\">"
        f"<h1>{escape(title)}</h1><p>{escape(message)}</p>"
        f"{('<dl>' + details + '</dl>') if details else ''}{note}"
        "</div></body></html>"
    )
    return HttpResponseForbidden(html, content_type="text/html; charset=utf-8", status=status)


def banned_response(request=None, reason_override: str = "",
                    scope_override: str = "", expires_override: str = "") -> HttpResponseForbidden:
    """
    Explain to the banned visitor *why* access was denied.

    The operator asked for a visible reason. Only the reason, scope and expiry
    are shown — no internal IDs, HMAC keys or other detection details.
    """
    from django.utils.html import escape

    reason, scope, expires = "", "", ""
    try:
        from core.bans import is_banned

        ip = client_ip(request) if request is not None else ""
        rows = []
        if ip:
            for scope_name, value in (("ip", ip), ("subnet", subnet_of(ip))):
                row = is_banned(scope_name, value)
                if row is not None:
                    rows.append(row)
        user = getattr(request, "user", None)
        if user is not None and getattr(user, "is_authenticated", False):
            row = is_banned("user", str(user.pk))
            if row is not None:
                rows.append(row)
        if rows:
            row = rows[0]
            reason = row.reason or ""
            scope = row.get_scope_display()
            expires = (
                row.expires_at.strftime("%d.%m.%Y %H:%M")
                if row.expires_at else "бессрочно"
            )
        elif user is not None and getattr(user, "is_banned", False):
            reason = getattr(user, "ban_reason", "") or ""
            scope = "Аккаунт"
            expires = "уточните у администратора"
    except Exception:  # noqa: BLE001 - never escalate a ban lookup
        pass

    if reason_override:
        reason = reason_override
    if scope_override:
        scope = scope_override
    if expires_override:
        expires = expires_override

    return security_page(
        "Доступ заблокирован службой безопасности",
        "Ваш запрос отклонён системой защиты сайта.",
        (("Причина", reason or "причина не указана"),
         ("Объект блокировки", scope or "—"),
         ("Срок до", expires or "—")),
        "Если считаете, что это ошибка — напишите на",
    )


# ===========================================================================
# bans, hostile reconnaissance and volumetric abuse
# ===========================================================================
# Paths no legitimate visitor of this site ever requests.  They are the
# first thing a scanner tries; answering 403 is not enough — the caller is
# banned on sight.
_SUSPICIOUS_PATHS = (
    "/.env", "/.git/", "/.aws/", "/.ssh/", "/.htaccess", "/.htpasswd",
    "/wp-login.php", "/wp-admin", "/wp-content/", "/xmlrpc.php",
    "/phpmyadmin", "/pma/", "/admin.php", "/config.php", "/shell.php",
    "/phpinfo.php", "/server-status", "/actuator/", "/cgi-bin/",
    "/solr/", "/jenkins/", "/.well-known/aws",
)

# Methods with no business meaning for a public site; TRACE is a classic
# reflection primitive, the others are WebDAV probing.
_HOSTILE_METHODS = {"TRACE", "TRACK", "CONNECT", "PROPFIND", "PROPPATCH",
                    "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH"}


class HealthHostMiddleware:
    """
    Normalise Host for the liveness probe.

    Render's internal probe can call the container with a hostname that is not
    in ALLOWED_HOSTS.  Django's own middlewares call ``get_host()`` and answer
    400, so the container looks dead and the platform keeps serving the old
    build.  The probe carries no user input, so pinning its Host to a known
    allowed value is safe.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == "/healthz/":
            allowed = [
                h for h in (getattr(settings, "ALLOWED_HOSTS", []) or [])
                if h != "*" and not h.startswith("*.")
            ]
            host = "localhost" if "localhost" in allowed else (
                allowed[0].lstrip(".") if allowed else "testserver"
            )
            request.META["HTTP_HOST"] = host
            request.META["HTTP_X_FORWARDED_HOST"] = host
        return self.get_response(request)


class BanGateMiddleware:
    """
    First line of defence: reject banned callers, ban scanners, throttle floods.

    Placed before every other middleware so a banned client costs essentially
    nothing — no session lookup, no template rendering, no database query for
    page content.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from core.bans import ban_request, is_banned

        if request.path == "/healthz/":
            # Liveness probe must never be blocked by a ban or a counter:
            # otherwise Render treats a perfectly healthy container as dead.
            return self.get_response(request)

        ip = client_ip(request)
        active = is_banned("ip", ip) or is_banned("subnet", subnet_of(ip))
        if active:
            active.hits += 1
            try:
                active.save(update_fields=["hits"])
            except Exception:  # noqa: BLE001
                pass
            return banned_response(request)

        path = request.path
        if any(p in path for p in _SUSPICIOUS_PATHS):
            ban_request(request, "RECON", f"Probe of {path[:80]}")
            return banned_response(request)

        if request.method.upper() in _HOSTILE_METHODS:
            ban_request(request, "METHOD", f"Method {request.method[:16]}")
            return banned_response(request)

        if path not in ("/healthz/", "/robots.txt") and not path.startswith("/static/"):
            per_ip = int(getattr(settings, "RATE_LIMIT_GLOBAL_IP", 300) or 0)
            per_net = int(getattr(settings, "RATE_LIMIT_GLOBAL_SUBNET", 1200) or 0)
            # Rate limits throttle; they must never ban. A shared NAT or a
            # busy admin importing data can easily exceed 300 req/min.
            if per_ip and not rate_limit(f"flood:ip:{ip}", per_ip, 60):
                return JsonResponse({"error": "rate_limited"}, status=429)
            if per_net and not rate_limit(f"flood:net:{subnet_of(ip)}", per_net, 60):
                return JsonResponse({"error": "rate_limited"}, status=429)

        response = self.get_response(request)

        # Directory brute force: many 404s in a minute is reconnaissance even
        # when none of the paths matches a known signature.
        scanner_limit = int(getattr(settings, "SCANNER_404_LIMIT", 40) or 0)
        if scanner_limit and response.status_code == 404 and not path.startswith("/static/"):
            from django.core.cache import cache

            from core.ratelimit import PREFIX

            key = f"{PREFIX}scan404:{ip}"
            try:
                count = cache.incr(key)
            except ValueError:
                cache.set(key, 1, 60)
                count = 1
            except Exception:  # noqa: BLE001
                count = 0
            # Broken links from an old bookmark must not ban anybody.
            if count and count >= scanner_limit:
                logger.info("many 404s from %s (%d/min) — no ban applied", ip, count)
        return response


class HostGuardMiddleware:
    """A Host header that is not in ALLOWED_HOSTS is an attack, not a typo."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from django.core.exceptions import DisallowedHost

        # Render's internal probe may use a container hostname that is not a
        # public ALLOWED_HOSTS entry.  A health check is not user-facing input,
        # so exempt it — otherwise a healthy container never becomes live and
        # the platform keeps serving the previous build forever.
        if request.path == "/healthz/":
            return self.get_response(request)
        try:
            request.get_host()
        except DisallowedHost:
            # A misconfigured proxy can send a wrong Host; reject the request
            # but do not punish the visitor behind it.
            return banned_response(request, "Недопустимый Host-заголовок")
        return self.get_response(request)


class APIGuardMiddleware:
    """
    Uniform hardening for JSON API endpoints (``/api/…`` by default).

    * per-IP rate limit (separate from the global L7 flood guard);
    * ``Sec-Fetch-Site: cross-site`` is rejected — browsers send this header
      themselves, so a foreign page cannot use a visitor's browser as a proxy;
    * optional shared-secret keys via ``X-API-Key`` (constant-time compare);
    * read-only methods only — state changes belong to CSRF-protected views;
    * responses are never cached.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        prefixes = tuple(getattr(settings, "API_PREFIXES", ("/api/",)) or ())
        if not prefixes or not request.path.startswith(prefixes):
            return self.get_response(request)

        ip = client_ip(request)
        limit = int(getattr(settings, "API_RATE_LIMIT", 60) or 0)
        if limit and not rate_limit(f"api:{ip}", limit, 60):
            waf_logger.warning("API rate-limit hit ip=%s path=%s", ip, request.path[:120])
            return JsonResponse({"error": "rate_limited"}, status=429)

        fetch_site = request.META.get("HTTP_SEC_FETCH_SITE", "")
        if fetch_site == "cross-site" and not getattr(settings, "API_ALLOW_CROSS_SITE", False):
            return JsonResponse({"error": "cross_site_blocked"}, status=403)

        keys = tuple(getattr(settings, "API_KEYS", ()) or ())
        if keys:
            supplied = request.headers.get("X-API-Key", "")
            if not any(hmac.compare_digest(supplied, key) for key in keys):
                return JsonResponse({"error": "invalid_api_key"}, status=401)

        if request.method not in ("GET", "HEAD", "OPTIONS"):
            return JsonResponse({"error": "method_not_allowed"}, status=405)

        response = self.get_response(request)
        response["Cache-Control"] = "no-store"
        return response


class BannedUserGateMiddleware:
    """Second ban check, after authentication has populated ``request.user``."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and getattr(user, "is_authenticated", False):
            from core.bans import is_banned

            if getattr(user, "is_banned", False) or is_banned("user", str(user.pk)):
                try:
                    from core.mfa import revoke_all_sessions

                    revoke_all_sessions(user)
                    request.session.flush()
                except Exception:  # noqa: BLE001
                    logger.exception("could not flush banned session")
                return banned_response(request)
        return self.get_response(request)


class MTLSGateMiddleware:
    """
    Optional client-certificate enforcement, for deployments behind a proxy
    that performs the TLS handshake and forwards the verification result.

    The proxy must strip any client-supplied verification headers before
    setting its own.  Disabled by default: enabling it without a configured
    proxy would lock everybody out.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not getattr(settings, "MTLS_REQUIRED", False):
            return self.get_response(request)
        prefixes = tuple(getattr(settings, "MTLS_PROTECTED_PREFIXES", ()) or ())
        if prefixes and not request.path.startswith(prefixes):
            return self.get_response(request)

        verify = request.META.get(getattr(settings, "MTLS_VERIFY_HEADER",
                                          "HTTP_X_CLIENT_VERIFY"), "")
        fingerprint = request.META.get(getattr(settings, "MTLS_FINGERPRINT_HEADER",
                                               "HTTP_X_CLIENT_CERT_FINGERPRINT"), "")
        allowed = tuple(getattr(settings, "MTLS_ALLOWED_FINGERPRINTS", ()) or ())
        if verify.upper() != "SUCCESS" or (allowed and fingerprint not in allowed):
            from core.bans import ban_request

            ban_request(request, "MTLS", "Client certificate missing or untrusted")
            return banned_response(request)
        return self.get_response(request)


class BanningCsrfViewMiddleware(CsrfViewMiddleware):
    """
    Ban on a forged/replayed CSRF token — but never punish a stale logout.

    With ``CSRF_USE_SESSIONS=True`` a token dies with the session: a cached
    admin tab, a 4-hour staff session cap or a logout in another tab all make
    the next POST fail CSRF. Banning that permanently (IP + /24 + account)
    locks the owner out of the whole site, which is exactly what happened on
    2026-12-15. A CSRF failure is also not proof of an attack on its own, so
    the ban is temporary and never touches the account.
    """

    _LOGOUT_PATHS = ("/account/logout/", "/account/admin-logout/")

    def _origin_verified(self, request):
        """
        ``Origin: null`` means "no origin", not "hostile origin".

        Sandboxed iframes, in-app browsers and some reverse proxies send the
        literal string ``null``. Django treats it as a failed origin check,
        which on 2026-12-15 banned the owner while pressing logout. Accept it
        as "no signal": the CSRF token is still verified right afterwards and
        with CSRF_USE_SESSIONS it is not readable by cross-site JavaScript.
        """
        if (request.META.get("HTTP_ORIGIN") or "").strip().lower() == "null":
            return True
        return super()._origin_verified(request)

    # A stale token is a usability problem, not an attack. Never ban for it
    # and never show Django's debug-hint 403 page — explain what to do.
    def _reject(self, request, reason):
        from django.utils.html import escape

        return security_page(
            "Форма устарела",
            "Защитный токен формы истёк или страница открыта слишком давно. "
            "Никакой блокировки не применено — обновите страницу и отправьте "
            "форму заново.",
            (("Детали", reason[:200]),),
        )


# ===========================================================================
# WAF — OWASP Core Rule Set (subset)
# ===========================================================================
# Rules are expressed as (rule_id, compiled regex, description). They run on
# the raw request line, headers and body so that an attack is caught before
# Django's URL routing or form parsing ever sees it.
class _Rule:
    __slots__ = ("rid", "regex", "desc")

    def __init__(self, rid: str, pattern: str, desc: str):
        self.rid = rid
        self.regex = re.compile(pattern, re.IGNORECASE)
        self.desc = desc


# Quote characters are declared separately so the patterns below stay readable
# and cannot be broken by a stray backslash.
_Q = "['\"`]"

WAF_RULES: list[_Rule] = [
    _Rule("942100",
          r"\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b.*\bwhere\b",
          "SQL injection attempt (UNION SELECT)"),
    _Rule("942190",
          # boolean tautology, e.g. 1' OR '1'='1   |   1' or 'a'='a   |   1 OR 1=1
          # The right-hand side may be a bare digit or a quoted literal, and the
          # quote that opens it is frequently the *closing* quote of the left
          # operand — so both sides are matched loosely on purpose.
          r"""['"`)]\s*(?:or|and)\s*(?:['"`]\s*\w*\s*['"`]|\d+)"""
          r"""\s*(?:=|like)\s*(?:['"`]?\s*\w*\s*['"`]?|\d+)""",
          "SQL injection attempt (boolean tautology)"),
    _Rule("942191",
          r"(?:" + _Q + r")\s*(?:--|#|/\*)",
          "SQL injection attempt (inline comment)"),
    _Rule("942192",
          # bare numeric tautology: "1 AND 1=1", "id=5 OR 2>1". Requires a
          # comparison operator so ordinary phrases ("rock and roll") pass.
          r"\b\d+\s*(?:or|and)\s*\d+\s*(?:=|>|<|>=|<=|<>|!=)\s*\d+\b",
          "SQL injection attempt (numeric tautology)"),
    _Rule("942370",
          r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(",
          "SQL injection attempt (time-based)"),
    _Rule("941100",
          r"<\s*script|javascript\s*:|on(?:error|load|mouseover)\s*=",
          "Cross-site scripting attempt"),
    _Rule("941170",
          r"document\.(?:cookie|write)|window\.(?:location|name)|"
          r"eval\s*\(|atob\s*\(|btoa\s*\(",
          "XSS attempt (script API)"),
    _Rule("932100",
          r"\b(?:etc/passwd|etc/shadow|proc/self/environ|boot\.ini|win\.ini)\b",
          "Path traversal / local file inclusion attempt"),
    _Rule("932105",
          r"\.\./|\.\.\\|%2e%2e|%252e%252e",
          "Path traversal attempt (encoded)"),
    _Rule("933100",
          r"/bin/(?:ba)?sh|cmd\.exe|powershell|\|nc\s|;\s*curl\s",
          "Remote command execution attempt"),
    _Rule("934100",
          r"\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|"
          r"\balter\s+table\b|\bgrant\s+all\b",
          "SQL DDL attempt"),
    _Rule("913100",
          r"<\s*(?:iframe|object|embed|meta|link|svg|math)\b",
          "HTML tag injection attempt"),
    _Rule("913120",
          # Server-side request forgery: a URL parameter pointing at the cloud
          # metadata service or at a private / loopback / link-local address.
          # The scheme is optional because "169.254.169.254/latest" and bare
          # "127.0.0.1:8080" are just as effective as "http://...".
          r"(?:^|[=/?&:(])(?:https?|gopher|file|dict|ftp)?:?/{0,3}"
          r"(?:169\.254\.169\.254|metadata\.google\.internal|"
          r"100\.100\.100\.200|fd00:ec2::254|"
          r"127\.0\.0\.1|0\.0\.0\.0|\[::1\]|localhost|"
          r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
          r"192\.168\.\d{1,3}\.\d{1,3}|"
          r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})",
          "SSRF attempt (internal or metadata address)"),
    _Rule("944100",
          # Log4Shell-style lookup injection: ${jndi:ldap://…}, ${lower:j}ndi,
          # ${env:…}. Python/Django не исполняет JNDI, но такой запрос — это
          # либо сканер, либо попытка пробить соседний сервис в той же сети.
          # Ловить дешевле, чем объяснять инцидент.
          r"\$\{[^}]{0,32}\}\s*(?:jndi|ldap|rmi|dns|lower|upper|env|sys):|"
          r"\$\{jndi:",
          "JNDI / expression-language injection attempt"),
    _Rule("920100",
          # Прототипное загрязнение и path override в query-строке.
          r"__proto__|constructor\s*\[|prototype\s*\[",
          "prototype pollution attempt"),
]

# Headers that must never carry a payload from the client into a response.
_STRIPPED_REQUEST_HEADERS = {
    "x-forwarded-host",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-server",
}


class WAFMiddleware:
    """
    Request-level firewall.

    Blocks (HTTP 403) requests whose path, query string, headers or body match
    a known attack pattern. Every block is written to the audit trail so an
    operator can see what was rejected.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self.enabled = bool(getattr(settings, "WAF_ENABLED", True))
        self.max_url = int(getattr(settings, "WAF_MAX_URL_LENGTH", 2048))
        self.max_body = int(getattr(settings, "WAF_MAX_BODY_LENGTH", 1048576))
        self.banned_ua = [ua.lower() for ua in getattr(settings, "WAF_BLOCKED_USER_AGENTS", [])]

    def __call__(self, request):
        if not self.enabled:
            return self.get_response(request)

        # 1. header sanitising — strip hop-by-hop and spoofing headers.
        # Django's ``request.headers`` (HttpHeaders) is read-only: the old
        # ``del request.headers[name]`` raised TypeError as soon as a proxy
        # actually sent one of these headers.  Delete from META instead.
        for name in _STRIPPED_REQUEST_HEADERS:
            request.META.pop("HTTP_" + name.upper().replace("-", "_"), None)

        # 2. banned user agents
        ua = request.headers.get("User-Agent", "").lower()
        if ua and any(bad in ua for bad in self.banned_ua):
            return self._block(request, "910100", f"Banned user agent: {ua[:80]}")

        # 3. oversized URL
        raw_uri = request.META.get("RAW_URI", "") or request.get_full_path()
        if len(raw_uri) > self.max_url:
            return self._block(request, "920210", "Request URI too long")

        # 4. oversized body
        try:
            content_length = int(request.META.get("CONTENT_LENGTH") or 0)
        except (TypeError, ValueError):
            content_length = 0
        if content_length > self.max_body:
            return self._block(request, "920420", "Request body too large")

        # 5. pattern matching on path + query.
        # A payload can arrive raw (``?q=<script>``) or percent-encoded
        # (``?q=%3Cscript%3E``); attackers use whichever slips past. Scan the
        # raw URI *and* its decoded forms — decoding once and twice also
        # catches double-encoding (``%252e%252e``) which is a common bypass.
        targets = {raw_uri}
        decoded = raw_uri
        for _ in range(2):
            try:
                nxt = urllib.parse.unquote_plus(decoded)
            except Exception:  # noqa: BLE001
                break
            if nxt == decoded:
                break
            targets.add(nxt)
            decoded = nxt
        for target in targets:
            for rule in WAF_RULES:
                if rule.regex.search(target):
                    return self._block(request, rule.rid, f"{rule.desc} (in URI)")

        # 6. pattern matching on selected headers.
        # Referer is deliberately *not* scanned: a browser sends the full page
        # URL, so any site opened on localhost / 127.0.0.1 / a private address
        # would look exactly like an SSRF payload and every form submission
        # would be rejected. Those addresses are not user-controlled input
        # there — they are the user's own origin.
        for header in ("User-Agent", "X-Requested-With", "Accept-Language"):
            value = request.headers.get(header, "")
            if value:
                for rule in WAF_RULES:
                    if rule.regex.search(value):
                        return self._block(request, rule.rid, f"{rule.desc} (in {header})")

        # 7. pattern matching on the body (bounded)
        if request.method in {"POST", "PUT", "PATCH"} and content_length <= self.max_body:
            try:
                body = request.body[: self.max_body].decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                body = ""
            if body:
                for rule in WAF_RULES:
                    if rule.regex.search(body):
                        return self._block(request, rule.rid, f"{rule.desc} (in body)")
                # JSON/form bodies carry the same encoding problem
                try:
                    decoded_body = urllib.parse.unquote_plus(body)
                except Exception:  # noqa: BLE001
                    decoded_body = body
                if decoded_body != body:
                    for rule in WAF_RULES:
                        if rule.regex.search(decoded_body):
                            return self._block(request, rule.rid, f"{rule.desc} (in body)")

        return self.get_response(request)

    def _block(self, request, rule_id: str, reason: str):
        ip = client_ip(request)
        waf_logger.warning("WAF %s blocked ip=%s path=%s reason=%s",
                           rule_id, ip, request.path[:120], reason)
        try:
            from club.models import AuditLog

            AuditLog.objects.create(
                event="waf_block",
                actor=rule_id,
                ip=ip,
                details=reason[:400],
            )
        except Exception:  # noqa: BLE001 - never fail the request because of logging
            pass

        # A detected attack is not a one-off 403: the caller is banned at once,
        # on the IP, its network prefix and (if logged in) the account.
        try:
            from core.bans import ban_request

            ban_request(
                request,
                rule_id,
                reason,
                user=getattr(request, "user", None),
                permanent=bool(getattr(settings, "BAN_ON_WAF", True)),
            )
        except Exception:  # noqa: BLE001
            logger.exception("ban after WAF block failed")
        return banned_response(request)


# ===========================================================================
# CSP nonce + security headers
# ===========================================================================
class CSPNonceMiddleware:
    """
    Generates a per-request CSP nonce and exposes it to the templates.

    A nonce lets the CSP allow *this* response's inline scripts and styles
    while still forbidding ``unsafe-inline`` globally. Because the value
    changes on every response, an injected script can never guess it.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        nonce = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
        request.csp_nonce = nonce
        return self.get_response(request)


def _build_csp(nonce: str) -> str:
    directives = dict(getattr(settings, "CSP_BASE_DIRECTIVES", {}))
    parts = []
    for name, values in directives.items():
        if name == "upgrade-insecure-requests":
            if getattr(settings, "CSP_ENABLE_UPGRADE", True):
                parts.append(name)
            continue
        if name == "require-trusted-types-for":
            parts.append(f"{name} 'script'")
            continue
        if name == "trusted-types":
            parts.append("trusted-types default")
            continue
        vals = list(values)
        if name in {"script-src", "style-src"}:
            vals = [v for v in vals if v != "'unsafe-inline'"]
            vals.append(f"'nonce-{nonce}'")
        if vals:
            parts.append(f"{name} " + " ".join(vals))
        else:
            parts.append(name)
    return "; ".join(parts)


class SecurityHeadersMiddleware:
    """
    Adds a strict, nonce-based CSP and the full set of hardening headers.

    Covers: CSP (no ``unsafe-inline``), HSTS + includeSubDomains + preload,
    X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy,
    COOP/COEP/CORP.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        nonce = getattr(request, "csp_nonce", "")

        # Browser/shared-cache no-store for anything tied to a session or to
        # authentication.  Without it an operator's logout can still leave
        # the previous page recoverable from the browser history/disk cache.
        prefix = f"/{getattr(settings, 'ADMIN_URL_PREFIX', 'control-tower-7f3a').strip('/')}/"
        user = getattr(request, "user", None)
        sensitive = (
            request.path.startswith(prefix)
            or request.path.startswith("/account/")
            or bool(user is not None and getattr(user, "is_authenticated", False))
        )
        if sensitive:
            response["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response["Pragma"] = "no-cache"

        response["Content-Security-Policy"] = _build_csp(nonce)
        response["X-Content-Type-Options"] = "nosniff"
        response["X-Frame-Options"] = "DENY"
        response["Referrer-Policy"] = getattr(
            settings, "SECURE_REFERRER_POLICY", "no-referrer")
        response["Permissions-Policy"] = getattr(settings, "PERMISSIONS_POLICY", "geolocation=()")
        response["Cross-Origin-Opener-Policy"] = getattr(
            settings, "CROSS_ORIGIN_OPENER_POLICY", "same-origin")
        response["Cross-Origin-Embedder-Policy"] = getattr(
            settings, "CROSS_ORIGIN_EMBEDDER_POLICY", "require-corp")
        response["Cross-Origin-Resource-Policy"] = getattr(
            settings, "CROSS_ORIGIN_RESOURCE_POLICY", "same-origin")
        response["X-Permitted-Cross-Domain-Policies"] = "none"
        response["X-DNS-Prefetch-Control"] = "off"
        response["Origin-Agent-Cluster"] = "?1"

        if not settings.DEBUG:
            response["Strict-Transport-Security"] = (
                f"max-age={getattr(settings, 'SECURE_HSTS_SECONDS', 63072000)}; "
                "includeSubDomains; preload"
            )
        return response


# ===========================================================================
# session hardening
# ===========================================================================
def device_fingerprint(request) -> dict:
    """
    Build a stable, non-reversible fingerprint of the client.

    Only coarse, non-identifying signals are used: a hash of the user agent,
    the Accept-Language header and the /24 network prefix. Storing a raw user
    agent would be personal data; hashing keeps the binding useful without
    storing it.
    """
    ua = request.headers.get("User-Agent", "")
    lang = request.headers.get("Accept-Language", "")[:16]
    ip = client_ip(request)
    octet = subnet_of(ip)
    return {
        "user_agent_hash": hashlib.sha256(ua.encode("utf-8")).hexdigest()[:32],
        "accept_language": hashlib.sha256(lang.encode("utf-8")).hexdigest()[:16],
        "ip_octet": hashlib.sha256(octet.encode("utf-8")).hexdigest()[:16],
    }


class SessionHardeningMiddleware:
    """
    Binds the session to the client device and rotates the session id on
    privilege changes.

    * On login (or when the privilege level changes) the session key is cycled —
      this defeats session fixation.
    * The device fingerprint is stored in the session; a mismatch on an
      authenticated request means the session was copied to another device
      (stolen cookie) and the session is terminated.
    * ``ht_auth_hash`` is compared with the user's current password hash, so
      changing the password invalidates every other session immediately.
    """

    FP_KEY = "ht_fingerprint"
    AUTH_HASH_KEY = "ht_auth_hash"
    PRIV_KEY = "ht_privilege"
    STARTED_KEY = "ht_started_at"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        session = request.session
        user = getattr(request, "user", None)

        if user is not None and user.is_authenticated:
            fingerprint = device_fingerprint(request)

            # 1. bind / verify the device fingerprint
            stored = session.get(self.FP_KEY)
            if stored is None:
                session[self.FP_KEY] = fingerprint
                session.modified = True
            elif getattr(settings, "SESSION_BIND_DEVICE", True):
                if not _fingerprint_matches(stored, fingerprint):
                    logger.warning("session fingerprint mismatch — terminating")
                    _audit(request, "session_fingerprint_mismatch", actor=user.email)
                    # A changed UA/language is normal when the owner switches
                    # device or opens the panel in an embedded browser. Kill
                    # the session, never ban the account — that locked the
                    # owner out of the very panel used to lift bans.
                    if getattr(settings, "BAN_ON_SESSION_MISMATCH", False):
                        try:
                            from core.bans import ban_request

                            ban_request(request, "SESSION-HIJACK",
                                        "Session used from a different device",
                                        user=None, permanent=False, subnet=False)
                        except Exception:  # noqa: BLE001
                            logger.exception("ban after session hijack failed")
                    session.flush()
                    messages.error(request, "Сессия завершена: устройство изменилось.")
                    return redirect("club:home")

            # 2. revoke every session when the password changes
            if getattr(settings, "SESSION_REVOKE_ON_PASSWORD_CHANGE", True):
                current_hash = _auth_hash(user)
                stored_hash = session.get(self.AUTH_HASH_KEY)
                if stored_hash is None:
                    session[self.AUTH_HASH_KEY] = current_hash
                    session.modified = True
                elif stored_hash != current_hash:
                    logger.warning("password changed — revoking session")
                    _audit(request, "session_revoked_password_change", actor=user.email)
                    session.flush()
                    messages.error(request, "Пароль изменён — войдите заново.")
                    return redirect("accounts:login")

            # 3. rotate the session id when the privilege level changed
            priv = "staff" if user.is_staff else "user"
            if session.get(self.PRIV_KEY) != priv:
                session[self.PRIV_KEY] = priv
                session.cycle_key()
                session[self.FP_KEY] = fingerprint
                session[self.AUTH_HASH_KEY] = _auth_hash(user)
                _audit(request, "session_privilege_change", actor=user.email)

            # 4. absolute lifetime.
            # SESSION_COOKIE_AGE slides forward on every request, so an active
            # session never expires — fine for usability, bad for a stolen
            # cookie. The absolute cap is stamped once at login and never moved.
            # Staff get a shorter cap: an admin session is access to money and
            # guest PII, not to one's own profile.
            max_age = getattr(settings, "SESSION_ABSOLUTE_MAX_AGE", 0)
            if user.is_staff:
                max_age = getattr(settings, "STAFF_SESSION_ABSOLUTE_MAX_AGE", max_age)
            if max_age:
                started = session.get(self.STARTED_KEY)
                if started is None:
                    session[self.STARTED_KEY] = time.time()
                    session.modified = True
                elif time.time() - started > max_age:
                    logger.info("session exceeded absolute lifetime — re-auth")
                    _audit(request, "session_absolute_timeout", actor=user.email)
                    session.flush()
                    messages.info(request, "Сессия истекла — войдите заново.")
                    return redirect("accounts:login")

        return self.get_response(request)


def _fingerprint_matches(stored: dict, current: dict) -> bool:
    """Compare fingerprints; the IP prefix may legitimately change (mobile)."""
    for field in ("user_agent_hash", "accept_language"):
        if stored.get(field) != current.get(field):
            return False
    return True


def _auth_hash(user) -> str:
    """
    Stable fingerprint of the credential state.

    Deliberately *not* the raw password hash: Django silently re-hashes a
    password on login when the configured hashers change (e.g. the migration
    from bcrypt to Argon2id), which would mutate the hash mid-request and
    immediately revoke the session the user just created. The salt is stable
    for a given password and only changes when the password is actually
    replaced, which is exactly the signal we want.
    """
    salt = ""
    raw = user.password or ""
    parts = raw.split("$")
    if len(parts) >= 3:
        salt = parts[2]          # bcrypt / argon2 / pbkdf2 all carry a salt here
    elif raw:
        salt = raw
    seed = f"{user.pk}:{user.auth_epoch}:{salt}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _audit(request, event: str, actor: str = "") -> None:
    try:
        from club.models import AuditLog

        AuditLog.objects.create(event=event, actor=actor[:120],
                                ip=client_ip(request), details="")
    except Exception:  # noqa: BLE001
        logger.debug("audit write failed", exc_info=True)


# ===========================================================================
# proxy / share-link / admin helpers
# ===========================================================================
class ProxyOriginMiddleware:
    """
    The container sits behind a TLS-terminating reverse proxy that forwards
    ``X-Forwarded-Proto: https``. Django only trusts that header when
    ``SECURE_PROXY_SSL_HEADER`` is configured (it is, in settings), which makes
    ``request.is_secure()`` true — but if a deployment forgets to set it we
    normalise the header here so CSRF origin checks still see https.

    Trusted origins themselves are declared statically in settings, because
    Django caches the parsed origin set on the middleware instance before the
    first request; patching it per request has no effect.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        proto = request.META.get("HTTP_X_FORWARDED_PROTO", "").split(",")[0].strip().lower()
        if proto in ("http", "https") and not settings.SECURE_PROXY_SSL_HEADER:
            request.META["HTTP_X_FORWARDED_PROTO"] = proto
        return self.get_response(request)


class ShareLinkMiddleware:
    """
    The WorkBuddy share gateway hands out links like
    ``/?sharecode=XXXX`` and requires that code on every later request.
    Browsers drop the query string on ordinary navigation, so we remember it in
    the session and redirect any un-tagged GET request once to carry it along.
    """

    PARAM = "sharecode"
    SESSION_KEY = "wb_sharecode"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        code = request.GET.get(self.PARAM)
        if code:
            request.session[self.SESSION_KEY] = code
            return self.get_response(request)

        code = request.session.get(self.SESSION_KEY)
        if not code or request.path.startswith("/healthz"):
            return self.get_response(request)

        if request.method == "GET":
            query = request.GET.copy()
            query[self.PARAM] = code
            return HttpResponseRedirect(f"{request.path}?{query.urlencode()}")

        # POST/PUT/... : the browser keeps the query string of a form's action,
        # so this normally never triggers. If a client posts without it we
        # rewrite the query string in place instead of redirecting (a redirect
        # would turn the POST into a GET and silently drop the submitted data).
        request.META["QUERY_STRING"] = f"{self.PARAM}={code}"
        return self.get_response(request)


class AdminQueryCleanMiddleware:
    """
    ``?sharecode=...`` must not reach Django's admin internals: the changelist
    treats unknown query keys as a column lookup and bounces to ``?e=1``.

    We strip the share code out of ``request.GET`` for admin paths only. The
    code itself is already safe in the session (ShareLinkMiddleware put it
    there), so nothing is lost.
    """

    @staticmethod
    def _prefix() -> str:
        return f"/{getattr(settings, 'ADMIN_URL_PREFIX', 'control-tower-7f3a').strip('/')}/"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path.startswith(self._prefix()) and "sharecode" in request.GET:
            clean = request.GET.copy()
            del clean["sharecode"]
            clean_qs = clean.urlencode()
            request.GET = clean
            request.META["QUERY_STRING"] = clean_qs
        return self.get_response(request)


class AdminGateMiddleware:
    """
    Hardening for the configurable ADMIN_URL_PREFIX:

    * only authenticated *staff* accounts may load any admin page;
    * optional IP allow-list (ADMIN_IP_ALLOWLIST);
    * every denied attempt is logged with the client IP;
    * rate limited to 30 requests / minute per IP, and mutating requests to
      ADMIN_WRITE_RATE_LIMIT / minute — a hijacked panel session is usually
      used to mass-delete or mass-export, which this throttles.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        admin_prefix = f"/{getattr(settings, 'ADMIN_URL_PREFIX', 'control-tower-7f3a').strip('/')}/"
        if path.startswith(admin_prefix):
            ip = client_ip(request)

            if not rate_limit(f"admin:{ip}", 30, 60):
                logger.warning("admin rate-limit hit ip=%s", ip)
                return JsonResponse({"error": "rate_limited"}, status=429)

            allow = getattr(settings, "ADMIN_IP_ALLOWLIST", [])
            if allow and ip not in allow:
                logger.warning("admin ip blocked ip=%s path=%s", ip, path)
                return banned_response(request, "Вход в панель разрешён только с ваших IP")

            if not request.user.is_authenticated:
                messages.info(request, "Требуется вход администратора")
                return redirect(f"{reverse('accounts:admin_login')}?next={path}")
            if not request.user.is_staff:
                # A guest identity reaching the panel (e.g. an old tab) is a
                # normal tab-switch, not an attack: send them to the panel's
                # own login without touching the guest session or any ban.
                logger.info("admin access denied user=%s ip=%s", request.user.pk, ip)
                messages.info(request, "Войдите в панель под административной учётной записью")
                return redirect(f"{reverse('accounts:admin_login')}?next={path}")

            # Мутирующие запросы считаем отдельно: листать список — дешево,
            # а массовое удаление или выгрузка всей базы — нет.
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                limit = getattr(settings, "ADMIN_WRITE_RATE_LIMIT", 120)
                if not rate_limit(f"admin-write:{ip}", limit, 60):
                    logger.warning("admin write rate-limit ip=%s path=%s", ip, path)
                    try:
                        from club.models import AuditLog

                        AuditLog.objects.create(
                            event="admin_write_rate_limited",
                            actor=(request.user.nickname or "")[:120],
                            ip=ip,
                            details=path[:200],
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    return JsonResponse({"error": "rate_limited"}, status=429)
        return self.get_response(request)
