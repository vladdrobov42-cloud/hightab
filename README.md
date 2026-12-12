# HIGHTAB — компьютерный клуб

Многостраничный сайт клуба с онлайн-регистрацией, бронированием мест и защищённой
админ-панелью. Стек: **Django + PostgreSQL (Supabase) + HTML/CSS/JS + Docker**.

## Что внутри

| Страница | URL | Назначение |
|---|---|---|
| Главная | `/` | Hero, тарифы, правила, загрузка зала |
| О клубе | `/about/` | Зоны, кодекс, режим работы |
| ПК | `/pcs/` | Конфигурации по зонам + карта всех 64 мест |
| Бронирование | `/booking/` | Форма с проверкой пересечений, живой расчёт цены |
| Билет | `/booking/<КОД>/` | Код брони (HT-XXXXXX), отмена |
| Контакты | `/contacts/` | Телефон/почта + форма обращения |
| Новости | `/news/` | Анонсы турниров |
| Кабинет | `/account/` | Баланс, бонусы, свои брони, профиль |
| Регистрация / вход | `/account/register/`, `/account/login/` | Карта гостя |
| Безопасность | `/account/security/` | TOTP, passkeys, активные сессии, смена пароля |
| Вход админа | `/account/admin-login/` | Защищённая точка входа (TOTP/passkey) |
| Админ-панель | `/control-tower-7f3a/` | Управление гостями, бронями, обращениями |
| Health | `/healthz/` | Проверка для Docker/orchestrator (БД + приложение) |

## Безопасность

Полный разбор — в [`SECURITY.md`](SECURITY.md). Кратко:

### Криптография
- **Пароли** — Argon2id (64 MiB, t=3, p=4). Fallback для старых хешей: bcrypt (cost 13) → PBKDF2 (870k итераций); при входе хеш прозрачно переписывается в Argon2id.
- **Данные** — AES-256-GCM в конверте: мастер-ключ (KEK) оборачивает ключи данных (DEK), у каждой строки свой nonce. Формат `enc:v2:<версия>:<обёрнутый DEK>:<payload>`.
- **Ротация ключей** — новый DEK выводится из KEK по `HKDF(info=b"dek:"+version)`, старые строки остаются читаемыми; `migrate_token()` переписывает `enc:v1:` в v2.
- **Пост-квантовая гибридная схема** — X25519 + ML-KEM-768, объединение через SHA3-256. Статус виден в `core.pqc.status()`.
- **Поиск по email** — слепой индекс HMAC-SHA256, выведенный из **KEK** (стабилен при ротации DEK); старые индексы поддерживаются и переиндексируются на лету.
- **Провайдеры ключей** — `env`, `vault` (HashiCorp KV v2), `kms` (AWS), `file` (0600).

### Аутентификация
- **Passkeys / WebAuthn (FIDO2)** — вход без пароля, аппаратные ключи и биометрия.
- **TOTP (RFC 6238)** — с защитой от повторного использования кода (хранится счётчик).
- **Резервные коды** — одноразовые, хранятся как хеши.
- **Привязка сессии к устройству** — отпечаток (UA + язык + подсеть); несовпадение завершает сессию.
- **Отзыв всех сессий** — при смене пароля, с инвалидацией через `auth_epoch`.
- **Защита от фиксации сессии** — `cycle_key()` при входе и смене привилегий.

### Транспорт и заголовки
- **Cookies** — `__Host-` префикс, `Secure`, `SameSite=Strict`, `HttpOnly`.
- **HSTS** — 2 года, `includeSubDomains`, `preload`.
- **CSP** — на nonce, `unsafe-inline` запрещён полностью.
- **COOP / COEP / CORP**, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`.

### Приложение
- **WAF** — 12 правил (OWASP CRS-подобные): SQLi, XSS, traversal, RCE, DDL. Сканирует URI (включая percent- и двойное percent-декодирование), заголовки и тело. Блокировка пишется в аудит.
- **Rate limiting** — по IP **и** по подсети /24 (защита от NAT-раздувания), адаптивные лимиты на вход/регистрацию/бронь/контакты.
- **Проверка на утечки** — Have I Been Pwned k-anonymity при регистрации и смене пароля.
- **SQL-инъекции** — только ORM; ни одного `raw()`/f-string в SQL.
- **IDOR / BOLA** — проверка владельца на каждом объектном запросе; чужой код брони отдаёт 404, а не 403 (не подтверждает существование).
- **Mass assignment** — строгие allowlist полей в формах.
- **Race condition** — бронирование в транзакции с `SELECT … FOR UPDATE` по месту.
- **SSRF** — `core/netguard.py`: DNS-резолв + блокировка приватных диапазонов и cloud-metadata.
- **XXE** — `core/safeio.py` через `defusedxml`, внешние сущности запрещены.
- **Path traversal** — `safe_join()` + `sanitise_filename()`.
- **Загрузки** — проверка MIME по сигнатуре, перекодирование изображений, отдельный каталог без прав на исполнение.
- **CSRF** — токен на всех POST; доверенные origin заданы статически (Django кэширует их до первого запроса).
- **Аудит** — неизменяемый журнал; в БД триггер запрещает `UPDATE`/`DELETE` по `club_auditlog`.

### База данных
- **RLS включён на всех 22 таблицах**, у `anon`/`authenticated` ноль привилегий.
- **Шифрование на диске** — Supabase, TLS обязателен (`DB_SSLMODE=require`).
- **Индексы** под пересечение броней и поиск по слепому индексу.

### CI/CD и эксплуатация
- **SAST** — bandit + semgrep (OWASP Top 10, Django).
- **SCA + SBOM** — pip-audit + CycloneDX.
- **Secret scanning** — gitleaks в pre-commit и в CI.
- **DAST** — OWASP ZAP baseline против поднятого приложения.
- **Django deploy checks** — `manage.py check --deploy --fail-level WARNING`.
- **Бэкапы 3-2-1** — `scripts/backup.py`: AES-256-GCM, SHA-256 от открытого текста, `--verify` ловит порчу, `--prune` по сроку.

## Локальный запуск

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # заполните DATABASE_URL и ключи
python manage.py migrate
python manage.py seed_club
python manage.py runserver
```

Откройте http://127.0.0.1:8000/

## Переменные окружения

Обязательные:

| Переменная | Назначение |
|---|---|
| `DJANGO_SECRET_KEY` | подпись сессий/CSRF |
| `DATABASE_URL` | Postgres (Supabase, session pooler, порт **5432**) |
| `MASTER_ENCRYPTION_KEY` | KEK конвертного шифрования — **не менять после первого запуска** |
| `FIELD_ENCRYPTION_KEY` | ключ для старых `enc:v1:` строк (по умолчанию = `MASTER_ENCRYPTION_KEY`) |

Публичный хост:

| Переменная | Назначение |
|---|---|
| `ALLOWED_HOSTS` | домены через запятую |
| `CSRF_TRUSTED_ORIGINS` | `https://ваш-домен` |
| `PUBLIC_HOST` | из него выводятся `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` |

Подробный список с значениями по умолчанию — в `.env.example`.

## Деплой

Приложение — это Django-сервис с PostgreSQL, поэтому статический хостинг
(Firebase Hosting и подобные) не подходит: нужны серверные сессии, WebAuthn и
транзакции.

Готовые конфигурации:

- **Render** — `render.yaml` (Blueprint, Docker, диск для `var/`).
- **Railway** — `railway.toml` (Dockerfile, healthcheck `/healthz/`).
- **Docker** — `Dockerfile` + `docker-compose.yml`.

Все три запускают `entrypoint.sh`, который ждёт БД, применяет миграции,
создаёт администратора и стартует gunicorn.

```bash
docker compose up --build
```

## Структура

```
hightab/          настройки, URL, WSGI
core/             крипто, WAF, middleware, PQC, netguard, safeio, MFA
accounts/         пользователи, формы, вход, MFA-представления
club/             сайт, брони, новости, аудит
templates/        шаблоны
static/           CSS/JS/логотипы
supabase/         sql_editor.sql — скрипт для Supabase SQL Editor
scripts/          backup.py — шифрованные бэкапы
.github/          security.yml — CI-пайплайн
```
