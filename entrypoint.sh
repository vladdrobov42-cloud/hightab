#!/bin/sh
# HIGHTAB container entrypoint.
#
# Secrets are generated once and persisted next to the database so a container
# restart/redeploy keeps reading the data it wrote (a changed
# FIELD_ENCRYPTION_KEY would make every encrypted row unreadable).
set -e

# .env is the single place to keep DATABASE_URL etc. Variables already present
# in the process environment (real hosting env vars) win over the file.
if [ -f "$(dirname "$0")/.env" ]; then
    while IFS='=' read -r key value; do
        case "$key" in ''|\#*) continue ;; esac
        eval "current=\${$key:-}"
        if [ -z "$current" ]; then
            export "$key=$value"
        fi
    done < "$(dirname "$0")/.env"
    echo "[hightab] .env загружен"
fi

SECRET_DIR="${SECRET_DIR:-$(dirname "$0")/var}"
mkdir -p "$SECRET_DIR"

# ---- generate stable secrets on first boot -------------------------------
if [ -z "$FIELD_ENCRYPTION_KEY" ]; then
    if [ -f "$SECRET_DIR/field.key" ]; then
        FIELD_ENCRYPTION_KEY=$(cat "$SECRET_DIR/field.key")
    else
        FIELD_ENCRYPTION_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
        printf '%s' "$FIELD_ENCRYPTION_KEY" > "$SECRET_DIR/field.key"
        chmod 600 "$SECRET_DIR/field.key"
        echo "[hightab] generated FIELD_ENCRYPTION_KEY -> $SECRET_DIR/field.key"
    fi
    export FIELD_ENCRYPTION_KEY
fi

if [ -z "$DJANGO_SECRET_KEY" ]; then
    if [ -f "$SECRET_DIR/django.key" ]; then
        DJANGO_SECRET_KEY=$(cat "$SECRET_DIR/django.key")
    else
        DJANGO_SECRET_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(50))")
        printf '%s' "$DJANGO_SECRET_KEY" > "$SECRET_DIR/django.key"
        chmod 600 "$SECRET_DIR/django.key"
        echo "[hightab] generated DJANGO_SECRET_KEY -> $SECRET_DIR/django.key"
    fi
    export DJANGO_SECRET_KEY
fi

# ---- envelope-encryption master key (KEK) --------------------------------
# The KEK wraps the per-version data keys (DEKs). It MUST be stable: a new KEK
# cannot unwrap any previously wrapped DEK, which would make every encrypted
# row unreadable. Hosting env vars win; otherwise persist it next to the DB.
if [ -z "$MASTER_ENCRYPTION_KEY" ]; then
    if [ -f "$SECRET_DIR/master.key" ]; then
        MASTER_ENCRYPTION_KEY=$(cat "$SECRET_DIR/master.key")
    else
        MASTER_ENCRYPTION_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
        printf '%s' "$MASTER_ENCRYPTION_KEY" > "$SECRET_DIR/master.key"
        chmod 600 "$SECRET_DIR/master.key"
        echo "[hightab] generated MASTER_ENCRYPTION_KEY -> $SECRET_DIR/master.key"
    fi
    export MASTER_ENCRYPTION_KEY
fi

# The legacy field key defaults to the same value so pre-rebrand ``enc:v1:``
# rows stay readable; override only if you have a different historical key.
if [ -z "$FIELD_ENCRYPTION_KEY" ]; then
    export FIELD_ENCRYPTION_KEY="$MASTER_ENCRYPTION_KEY"
fi

# WebAuthn relying-party settings follow the public host unless set explicitly.
if [ -z "$WEBAUTHN_RP_ID" ] && [ -n "$PUBLIC_HOST" ]; then
    export WEBAUTHN_RP_ID="$PUBLIC_HOST"
fi
if [ -z "$WEBAUTHN_ORIGIN" ] && [ -n "$PUBLIC_HOST" ]; then
    export WEBAUTHN_ORIGIN="https://$PUBLIC_HOST"
fi
export KEY_PROVIDER="${KEY_PROVIDER:-env}"

# The hosting gateway terminates TLS and proxies to us; trust its scheme/host
# so CSRF origins resolve to https://<host> instead of http://<host>.
export USE_X_FORWARDED_HOST="${USE_X_FORWARDED_HOST:-True}"
export SECURE_PROXY_SSL_HEADER="HTTP_X_FORWARDED_PROTO,https"

echo "[hightab] waiting for database…"
python - <<'PY'
import os, sys, time

url = os.environ.get("DATABASE_URL") or os.environ.get("SUPABASE_DB_URL")
if not url:
    print("[hightab] no DATABASE_URL — using local sqlite")
    sys.exit(0)

try:
    import psycopg2
except ImportError:
    print("[hightab] psycopg2 missing — skipping db wait")
    sys.exit(0)

for attempt in range(1, 31):
    try:
        # Supabase's pooler signs with its own CA, so verify-full needs the
        # bundled chain; without it libpq falls back to "require" (encrypted,
        # but unauthenticated). Keep the two in sync with settings.py.
        _mode = os.environ.get("DB_SSLMODE", "verify-full")
        _ca = os.environ.get("DB_SSLROOTCERT", "/app/certs/supabase-ca.crt")
        _kw = {"connect_timeout": 5, "sslmode": _mode}
        if os.path.isfile(_ca):
            _kw["sslrootcert"] = _ca
        else:
            for _alt in ("/app/var/supabase-ca.crt", "/app/certs/supabase-ca.crt"):
                if os.path.isfile(_alt):
                    _kw["sslrootcert"] = _alt
                    break
            else:
                _kw["sslmode"] = "require"
        conn = psycopg2.connect(url, **_kw)
        conn.close()
        print("[hightab] database is reachable")
        break
    except Exception as exc:  # noqa: BLE001
        print(f"[hightab] db not ready ({attempt}/30): {exc.__class__.__name__}")
        time.sleep(2)
else:
    print("[hightab] database unreachable, continuing anyway")
PY

python manage.py migrate --noinput

# Таблица для общего кеша (см. CACHES в settings). Идемпотентно: если таблица
# уже есть, команда ничего не меняет. Нужна до старта gunicorn — без неё
# счётчики лимитов не переживут перезапуск и не будут общими для воркеров.
python manage.py createcachetable

# Administrator bootstrap. ADMIN_PASSWORD is an optional *bootstrap* input: it is
# never written to a file and never re-applied on later boots (that would undo a
# password change made in the panel). The account itself lives in the database —
# in Supabase when DATABASE_URL is set — as a bcrypt hash only.
if [ -z "$ADMIN_EMAIL" ]; then
    ADMIN_EMAIL="admin@hightab.by"
    export ADMIN_EMAIL
fi
if [ -z "$ADMIN_PASSWORD" ]; then
    if python manage.py has_admin; then
        echo "[hightab] администратор уже есть в базе — пароль не меняем"
    else
        ADMIN_PASSWORD=$(python -c "import secrets;print(secrets.token_urlsafe(18))")
        export ADMIN_PASSWORD
        echo "=============================================================="
        echo " HIGHTAB — первичный администратор (пароль не сохранён в файлах)"
        echo "   email:    $ADMIN_EMAIL"
        echo "   password: $ADMIN_PASSWORD"
        echo "   вход:     /account/admin-login/"
        echo " Сохраните пароль: он больше не будет показан."
        echo "=============================================================="
    fi
fi

python manage.py seed_club

# Администратор живёт в базе данных (Supabase), а не в файлах проекта.
# Команда идемпотентна и выполняется на каждом старте: если аккаунта нет —
# создаёт, если есть — синхронизирует флаги staff/superuser.
python manage.py ensure_admin

python manage.py collectstatic --noinput --clear >/dev/null

# Gunicorn принимает здесь ТОЛЬКО адреса, не CIDR: попытка передать
# 10.0.0.0/8 валит запуск процесса ("does not appear to be an IPv4 or
# IPv6 address"). Настоящий разбор X-Forwarded-For делает Django
# (core.middleware.client_ip) — он читает заголовок справа и проверяет
# доверенные сети сам.  Поэтому gunicorn не должен переписывать
# REMOTE_ADDR по клиентскому заголовку: оставляем только loopback.
_FORWARDED_ALLOW="${FORWARDED_ALLOW_IPS:-127.0.0.1,::1}"

exec gunicorn hightab.wsgi:application \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-3}" \
    --threads 4 \
    --timeout 60 \
    --graceful-timeout 30 \
    --keep-alive 2 \
    --limit-request-line 4096 \
    --limit-request-fields 100 \
    --limit-request-field_size 8190 \
    --access-logfile - \
    --error-logfile - \
    --forwarded-allow-ips="$_FORWARDED_ALLOW"
