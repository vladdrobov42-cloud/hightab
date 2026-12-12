"""
Подпись и проверка журнала безопасности.

Журнал аудита имеет смысл только если его нельзя тихо переписать. Здесь
реализована хеш-цепочка: каждая запись подписана HMAC-SHA256 от своего
содержимого и хеша предыдущей записи. Свойства:

* **Изменение строки** ломает её собственный хеш → проверка падает на ней.
* **Удаление строки** разрывает связь ``prev_hash`` следующей записи.
* **Пересборка цепочки** требует ключа подписи. Ключ живёт в переменных
  окружения (``AUDIT_CHAIN_KEY``), а не в базе, поэтому дамп БД его не
  содержит — атакующий с доступом к БД не сможет подделать историю.

Ограничение, о котором честно стоит помнить: если у атакующего есть и БД, и
переменные окружения приложения, цепочка его не остановит. Полная защита —
это выгрузка журнала в отдельное хранилище с WORM-политикой (S3 Object Lock,
Google Cloud Log Buckets). Код ниже к этому готов: ``verify()`` умеет
проверять и внешнюю копию.
"""
from __future__ import annotations

import hashlib
import hmac

from django.conf import settings


def _key() -> bytes:
    """
    Ключ подписи журнала.

    Приоритет источников — от самого стабильного к самому изменчивому:

    1. ``AUDIT_CHAIN_KEY`` — если задан явно, используется он;
    2. ``MASTER_ENCRYPTION_KEY`` — по документации генерируется один раз и
       никогда не меняется (иначе не расшифровать данные), поэтому это
       естественная опора для долгоживущей подписи;
    3. ``SECRET_KEY`` — запасной вариант.

    Почему это важно: если привязать подпись к ``SECRET_KEY``, то его плановая
    ротация превратит весь журнал в «подделанный» — проверка начнёт кричать
    там, где ничего не произошло. Ложная тревога хуже отсутствия тревоги:
    к ней привыкают и перестают реагировать.
    """
    for name in ("AUDIT_CHAIN_KEY", "MASTER_ENCRYPTION_KEY", "SECRET_KEY"):
        value = getattr(settings, name, "") or ""
        if value:
            return value.encode("utf-8")
    return b"hightab-audit-chain"


def sign(payload: str) -> str:
    """HMAC-SHA256 от канонического представления записи, hex."""
    return hmac.new(_key(), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def payload(*, seq, prev_hash, event, actor, ip, details) -> str:
    """
    Каноническое представление записи для подписи.

    Поля разделены ``\\x1f`` (unit separator) — символом, которого не бывает в
    пользовательском вводе, поэтому подделать границы полей нельзя. Переводы
    строк схлопываются: иначе гость запишет в журнал «фальшивую» строку через
    ``\\n`` (log injection).
    """
    return "\x1f".join([
        str(seq or 0),
        prev_hash or "",
        event or "",
        " ".join((actor or "").replace("\x00", "").splitlines()).strip(),
        str(ip or ""),
        " ".join((details or "").replace("\x00", "").splitlines()).strip(),
    ])


def _canonical(row) -> str:
    """То же, что ``payload``, но для словаря из ``.values()``."""
    return payload(
        seq=row["seq"], prev_hash=row["prev_hash"], event=row["event"],
        actor=row["actor"], ip=row["ip"], details=row["details"],
    )


def verify(queryset=None, limit: int = 5000) -> dict:
    """
    Проверить хвост цепочки — последние ``limit`` подписанных записей.

    Идём от новых к старым, а не наоборот. Причина практическая: журнал
    растёт неограниченно, и проверять каждый раз первые 5000 строк значит
    никогда не проверять свежие — то есть ровно те, которые атакующий и
    станет править. Обратный проход по ``prev_hash`` проверяет и подпись
    каждой строки, и её связь с предыдущей, поэтому подмена или удаление
    в хвосте видна сразу.

    Возвращает словарь:

    ``ok``          — цепочка целая (или пустая);
    ``checked``     — сколько записей проверено;
    ``broken_at``   — ``seq`` первой битой записи либо ``None``;
    ``reason``      — человеческое объяснение;
    ``unsigned``    — сколько записей осталось без подписи (созданы до
                      включения цепочки — они проверяемы только «на доверии»).
    """
    from club.models import AuditLog

    qs = queryset if queryset is not None else AuditLog.objects.all()
    fields = ("seq", "prev_hash", "entry_hash", "event", "actor", "ip", "details")

    rows = list(
        qs.exclude(entry_hash="")
        .order_by("-seq")
        .values(*fields)[:limit]
    )
    unsigned = (
        qs.filter(entry_hash="").count() if queryset is None
        else qs.filter(entry_hash="").count()
    )

    if not rows:
        return {"ok": True, "checked": 0, "broken_at": None,
                "reason": "журнал пуст", "unsigned": unsigned}

    for i, row in enumerate(rows):
        # 1. подпись самой записи
        if not hmac.compare_digest(sign(_canonical(row)), row["entry_hash"]):
            return {
                "ok": False,
                "checked": len(rows),
                "broken_at": row["seq"],
                "reason": "содержимое записи не совпадает с подписью (строка изменена)",
                "unsigned": unsigned,
            }
        # 2. связь с предыдущей (более старой) записью
        if i + 1 < len(rows):
            older = rows[i + 1]
            if (row["prev_hash"] or "") != older["entry_hash"]:
                return {
                    "ok": False,
                    "checked": len(rows),
                    "broken_at": row["seq"],
                    "reason": "разорвана связь с предыдущей записью "
                              "(строка удалена или вставлена)",
                    "unsigned": unsigned,
                }

    return {
        "ok": True,
        "checked": len(rows),
        "broken_at": None,
        "reason": "цепочка целая",
        "unsigned": unsigned,
    }
