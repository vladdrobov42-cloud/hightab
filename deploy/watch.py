#!/usr/bin/env python3
"""Security event watcher (VERIX `deploy/watch.js` analogue).

Reads structured log lines from stdin (or a journalctl command given as an
argument) and reports high-severity WAF / ban / CSRF events. Intended to be
fed into WORM storage or SIEM; does not modify the database.

    journalctl -u hightab -f --no-pager | python deploy/watch.py
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone

INTERESTING = re.compile(
    r"(WAF \d+ blocked|ban_created|ban_lifted|CSRF failure|session fingerprint|"
    r"session_revoked|admin ip blocked|admin rate-limit|mfa login ok|audit log failed)"
)


def main() -> int:
    count = 0
    for line in sys.stdin:
        if not INTERESTING.search(line):
            continue
        count += 1
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "service": "hightab",
            "event": line.strip()[:500],
        }
        print(json.dumps(record, ensure_ascii=False), flush=True)
    return 0 if count else 0


if __name__ == "__main__":
    raise SystemExit(main())
