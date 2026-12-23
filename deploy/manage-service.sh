#!/bin/sh
# HIGHTAB — safe service management helper for a self-managed VPS.
set -eu
ACTION="${1:-status}"
case "$ACTION" in
  start|stop|restart|reload|status|enable|disable)
    sudo systemctl "$ACTION" hightab
    ;;
  audit)
    cd /app && python3 scripts/audit_30.py
    ;;
  check)
    cd /app && python3 deploy/public-check.py
    ;;
  bans)
    cd /app && python3 manage.py shell -c "
from club.models import SecurityBan
for b in SecurityBan.objects.filter(active=True).order_by('-created_at')[:30]:
    print(b.pk, b.created_at.isoformat(), b.kind, b.mask, b.rule_id, b.reason)
"
    ;;
  backup)
    cd /app && python3 scripts/backup.py && python3 scripts/backup.py --verify && python3 scripts/backup.py --prune
    ;;
  *)
    echo "usage: $0 {start|stop|restart|reload|status|enable|disable|audit|check|bans|backup}" >&2
    exit 2
    ;;
esac
