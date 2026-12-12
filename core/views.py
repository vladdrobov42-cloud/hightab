"""Health check + favicon fallback."""
import logging

from django.http import JsonResponse
from django.db import connection

log = logging.getLogger("hightab")


def healthz(request):
    """
    Liveness/readiness probe.

    The database is checked because a container that cannot reach Postgres
    cannot serve a single page — reporting "ok" there would keep a dead
    instance behind the load balancer. The detail is logged but never
    returned: the response body is public and must not leak host names or
    driver errors.
    """
    db_ok = True
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except Exception as exc:  # noqa: BLE001
        db_ok = False
        log.warning("healthz: database check failed: %s", exc.__class__.__name__)

    status = 200 if db_ok else 503
    return JsonResponse({"status": "ok" if db_ok else "degraded", "db": db_ok}, status=status)
