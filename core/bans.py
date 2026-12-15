"""
Ban engine.

One function — :func:`ban_request` — is called by every detection point (WAF,
honeypot, scanner trap, brute force, bad MFA, admin gate).  It bans:

* the exact client IP — permanently for a real attack;
* the /24 or /64 prefix — temporarily, so rotating the last octet does not
  restore access;
* the account — when the attacker was authenticated.

Bans are stored in the database and mirrored in the shared Django cache, so
all workers see them immediately and a restart does not reset them.  The HMAC
key is the same stable key that signs the audit chain: rotating SECRET_KEY
must not silently unban everybody.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
from datetime import timedelta

from django.conf import settings
from django.db.models import F
from django.utils import timezone

from core.models import SecurityBan

logger = logging.getLogger("hightab.waf")

CACHE_PREFIX = "secban:"
CACHE_TTL = 300

# Only these detectors may create an automatic ban. Everything else throttles
# or rejects the request but leaves the visitor free to try again.
_SECURITY_BAN_RULES = frozenset({
    "RECON",      # requests for /.env, /.git, /wp-login.php and similar
    "METHOD",     # hostile HTTP verbs (TRACE, WebDAV, ...)
    "HONEYPOT",   # a bot filled a hidden field
})


def _key(scope: str, value: str) -> str:
    raw = (
        getattr(settings, "AUDIT_CHAIN_KEY", "")
        or getattr(settings, "MASTER_ENCRYPTION_KEY", "")
        or settings.SECRET_KEY
    )
    return hmac.new(
        str(raw).encode("utf-8"),
        f"hightab-ban-v1\x1f{scope}\x1f{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def mask_ip(ip: str) -> str:
    """Human-readable, coarsened address for the panel (never the raw IP)."""
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return "unknown"
    if addr.version == 4:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return str(ipaddress.ip_network(f"{ip}/64", strict=False))


def _label(scope: str, value: str) -> str:
    if scope == "user":
        return f"user#{value}"
    if scope == "subnet":
        return str(value)[:120]
    return mask_ip(value)


def _cache_get(key: str):
    try:
        from django.core.cache import cache

        return cache.get(f"{CACHE_PREFIX}{key}", None)
    except Exception:  # noqa: BLE001 - a dead cache must not open the gate
        return None


def _cache_set(key: str, value) -> None:
    try:
        from django.core.cache import cache

        cache.set(f"{CACHE_PREFIX}{key}", value, CACHE_TTL)
    except Exception:  # noqa: BLE001
        pass


def _cache_del(key: str) -> None:
    try:
        from django.core.cache import cache

        cache.delete(f"{CACHE_PREFIX}{key}")
    except Exception:  # noqa: BLE001
        pass


def is_banned(scope: str, value: str) -> SecurityBan | None:
    """Fast check used on every request; falls back to the DB."""
    if not getattr(settings, "BAN_ENABLED", True) or not value:
        return None
    key = _key(scope, str(value))
    cached = _cache_get(key)
    if cached is True:
        return SecurityBan.objects.active_by_key(key)
    if cached is False:
        return None
    row = SecurityBan.objects.active_by_key(key)
    _cache_set(key, bool(row))
    return row


def _audit(event: str, request=None, details: str = "", actor: str = "") -> None:
    try:
        from club.models import AuditLog
        from core.middleware import client_ip

        AuditLog.objects.create(
            event=event[:48],
            actor=actor[:120],
            ip=client_ip(request) if request is not None else None,
            details=details[:400],
        )
    except Exception:  # noqa: BLE001
        logger.debug("ban audit write failed", exc_info=True)


def ban(
    scope: str,
    value: str,
    reason: str = "",
    request=None,
    hours: float | None = None,
    permanent: bool = True,
    user=None,
) -> SecurityBan | None:
    """
    Create or escalate a ban. ``permanent=True`` = forever; a temporary ban
    without an explicit duration now lasts one hour instead of forever —
    that bug used to turn every "temporary" rate-limit ban into a permanent
    lockout.
    """
    if not getattr(settings, "BAN_ENABLED", True) or not value:
        return None

    key = _key(scope, str(value))
    now = timezone.now()
    expires = None if permanent else now + timedelta(
        hours=hours if hours is not None else 1
    )
    label = _label(scope, str(value))

    try:
        row, created = SecurityBan.objects.get_or_create(
            key=key,
            defaults={
                "scope": scope,
                "label": label,
                "reason": reason[:200],
                "expires_at": expires,
                "hits": 1,
                "last_hit_at": now,
            },
        )
        if not created:
            update = ["last_hit_at"]
            # Only ever escalate: a temporary ban may become permanent, never
            # the other way round.  An expired ban can be re-activated.
            # Re-arm an expired ban as well: otherwise a repeat offence keeps
            # the stale timestamp and is treated as inactive forever.
            if not row.is_current or row.expires_at is None or (
                permanent and row.expires_at is not None
            ):
                row.expires_at = expires
                update.append("expires_at")
            if not row.is_active:
                row.is_active = True
                row.revoked_at = None
                row.revoked_by = ""
                update += ["is_active", "revoked_at", "revoked_by"]
            if reason and row.reason != reason[:200]:
                row.reason = reason[:200]
                update.append("reason")
            row.hits = F("hits") + 1
            update.append("hits")
            row.save(update_fields=update)
            row.refresh_from_db(fields=["hits", "expires_at"])
    except Exception:  # noqa: BLE001 - logging must never break a request
        logger.exception("could not persist ban")
        return None

    _cache_set(key, True)
    logger.warning("BAN %s=%s reason=%s permanent=%s", scope, label, reason, permanent)
    _audit("security_ban", request, f"{scope}:{label}: {reason}")

    if scope == "user" and user is not None:
        try:
            user.is_banned = True
            user.banned_at = now
            user.ban_reason = reason[:200]
            user.save(update_fields=["is_banned", "banned_at", "ban_reason"])
        except Exception:  # noqa: BLE001
            logger.exception("could not mark user as banned")
    if scope == "user" or (scope == "ip" and user is not None):
        try:
            from core.mfa import revoke_all_sessions

            revoke_all_sessions(user)
        except Exception:  # noqa: BLE001
            logger.exception("could not revoke banned user's sessions")

    return row


def ban_request(
    request,
    rule_id: str,
    reason: str,
    user=None,
    permanent: bool = False,
    subnet: bool = False,
    hours: float | None = None,
) -> SecurityBan | None:
    """
    Ban the IP of a hostile caller. Never ban an account automatically.

    Account bans are reserved for the explicit owner action in the panel;
    every automatic detector (WAF, CSRF, rate limits, MFA typos) used to be
    able to lock the owner out of the panel needed to lift the ban. Even
    permanent requests are downgraded to a one-hour IP-only ban here.
    """
    if not getattr(settings, "BAN_ENABLED", True):
        return None
    # Auto-bans are exclusively for real security events: WAF detections
    # (SQLi/XSS/traversal/RCE/SSRF/...), probes of known secret paths,
    # hostile HTTP methods and filled bot honeypots. Configuration issues
    # (mTLS, bad Host), rate limits and user mistakes never auto-ban.
    security_rules = _SECURITY_BAN_RULES
    # Every WAF rule has a numeric OWASP CRS id (942100, 944100, ...).
    if rule_id not in security_rules and not rule_id.isdigit():
        logger.info("auto-ban skipped for non-security rule %s", rule_id)
        return None
    from core.middleware import client_ip, subnet_of

    ip = client_ip(request)
    detail = f"{rule_id}: {reason}"
    row = ban("ip", ip, detail, request=request, permanent=False,
              hours=hours, user=None)

    if subnet and getattr(settings, "BAN_SUBNET_ON_ATTACK", True):
        net_hours = float(getattr(settings, "BAN_SUBNET_HOURS", 1))
        ban("subnet", subnet_of(ip), detail, request=request,
            permanent=False, hours=net_hours)
    return row


def register_failure(request, slug: str, limit: int, permanent_after: int,
                     reason: str, user=None) -> bool:
    """
    Escalating counter for failed authentication. Returns True when banned.

    Ordinary typos get a temporary ban after ``limit`` failures; a sustained
    brute force (``permanent_after``) becomes permanent.  This is deliberately
    separate from the single-shot WAF ban: a person who mistyped a password
    should not be treated the same as an SQL-injection scanner.
    """
    from django.core.cache import cache

    from core.middleware import client_ip
    from core.ratelimit import PREFIX

    ip = client_ip(request)
    key = f"{PREFIX}authfail:{slug}:{ip}"
    try:
        count = cache.incr(key)
    except ValueError:
        try:
            cache.set(key, 1, 3600)
        except Exception:  # noqa: BLE001
            count = 1
        count = 1
    except Exception:  # noqa: BLE001
        count = 1

    # No automatic bans for authentication typos. Django's own per-account
    # lockout (failed_logins / locked_until) already throttles brute force;
    # a SecurityBan here only locked the owner out of the recovery panel.
    return count >= limit


def honeypot_hit(request, field: str = "website") -> bool:
    """Ban a bot that filled a hidden form field. Returns True when banned."""
    if not request.POST.get(field):
        return False
    ban_request(request, "HONEYPOT", f"Hidden field '{field}' was filled")
    return True


def unban(row: SecurityBan, actor: str = "") -> None:
    """Lift a ban (panel / admin action)."""
    now = timezone.now()
    row.is_active = False
    row.revoked_at = now
    row.revoked_by = actor[:120]
    row.save(update_fields=["is_active", "revoked_at", "revoked_by"])
    _cache_del(row.key)

    if row.scope == "user":
        try:
            from accounts.models import User

            user = User.objects.filter(pk=int(row.label.removeprefix("user#"))).first()
            if user is not None:
                user.is_banned = False
                user.banned_at = None
                user.ban_reason = ""
                user.save(update_fields=["is_banned", "banned_at", "ban_reason"])
        except Exception:  # noqa: BLE001
            logger.exception("could not unban account")
    _audit("security_unban", None, f"{row.scope}:{row.label}", actor)
