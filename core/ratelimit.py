"""
Общий счётчик запросов для всех воркеров.

Зачем это отдельный модуль. Раньше лимит жил в словаре внутри процесса: это
работало, пока gunicorn запускал один воркер. В продакшене их три, и каждый
считал свои попытки — значит реальный лимит был втрое выше заявленного, а
перезапуск контейнера обнулял счётчики совсем.

Здесь счётчик живёт в кеше Django. По умолчанию это таблица в Postgres
(``django_cache``), поэтому:

* лимит общий для всех воркеров и всех реплик;
* он переживает перезапуск;
* не нужен отдельный сервис вроде Redis.

Если позже появится Redis, достаточно поменять ``CACHES`` в настройках —
интерфейс не изменится.

Алгоритм — фиксированное окно: первый запрос создаёт ключ с TTL, дальше
счётчик растёт через атомарный ``incr``. Скользящее окно точнее, но требует
хранить список меток времени; для защиты от перебора хватает и этого.
"""
from __future__ import annotations

import logging
import time

from django.core.cache import cache

logger = logging.getLogger("django.security")

PREFIX = "rl:"

# Недоступность кеша запоминаем на короткое время, чтобы не бить в него
# каждым запросом и не ждать таймаута на каждом. Пять секунд — достаточно,
# чтобы middleware переключился на локальный счётчик и вернулся обратно.
_PROBE_TTL = 5.0
_probe: dict[str, float] = {"down_until": 0.0}


def cache_available() -> bool:
    """Быстрая проверка «кеш жив». Без сети, если он недавно падал."""
    if _probe["down_until"] > time.monotonic():
        return False
    try:
        cache.get(f"{PREFIX}__probe")
        return True
    except Exception:  # noqa: BLE001 — кеш недоступен
        logger.warning("rate limit cache unavailable", exc_info=True)
        _probe["down_until"] = time.monotonic() + _PROBE_TTL
        return False


def hit(key: str, limit: int, window: int) -> bool:
    """
    Учесть попытку. ``True`` — можно продолжать, ``False`` — лимит исчерпан.

    При недоступности кеша возвращаем ``True``: падение кеша не должно
    превращаться в отказ обслуживания для всех. Вызывающий код в этом случае
    должен применить собственный запасной счётчик — так делает
    ``core.middleware.rate_limit``.
    """
    if not limit or limit <= 0:
        return True

    cache_key = f"{PREFIX}{key}"
    try:
        # ``add`` атомарен: только один воркер создаст ключ, остальные
        # получат False и пойдут в ``incr``.
        if cache.add(cache_key, 1, window):
            return True
        try:
            return cache.incr(cache_key) <= limit
        except ValueError:
            # Ключ успел истечь между add и incr — начинаем окно заново.
            cache.set(cache_key, 1, window)
            return True
    except Exception:  # noqa: BLE001 — кеш недоступен
        logger.warning("rate limit cache unavailable, allowing request", exc_info=True)
        _probe["down_until"] = time.monotonic() + _PROBE_TTL
        return True


def reset(key: str) -> None:
    """Сбросить счётчик (например, после успешного входа)."""
    try:
        cache.delete(f"{PREFIX}{key}")
    except Exception:  # noqa: BLE001
        pass
