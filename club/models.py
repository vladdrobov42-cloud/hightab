from django.db import models, transaction

from core.fields import BlindIndexField, EncryptedCharField, EncryptedTextField


class Seat(models.Model):
    ZONE_CHOICES = [
        ("standard", "Standard"),
        ("vip", "VIP-комната"),
        ("tournament", "Турнирная зона"),
        ("console", "Консоль"),
    ]

    number = models.PositiveSmallIntegerField("Номер места", unique=True)
    zone = models.CharField("Зона", max_length=16, choices=ZONE_CHOICES, default="standard")
    cpu = models.CharField("CPU", max_length=64, blank=True)
    gpu = models.CharField("GPU", max_length=64, blank=True)
    monitor = models.CharField("Монитор", max_length=64, blank=True)
    is_active = models.BooleanField("Активно", default=True)

    class Meta:
        verbose_name = "Место"
        verbose_name_plural = "Места"
        ordering = ["number"]

    def __str__(self) -> str:
        return f"PC-{self.number:02d}"


class Tariff(models.Model):
    code = models.SlugField("Код", unique=True)
    name = models.CharField("Название", max_length=64)
    price_per_hour = models.DecimalField("Цена за час", max_digits=8, decimal_places=2)
    description = models.TextField("Описание", blank=True)
    features = models.JSONField("Что входит", default=list, blank=True)
    highlight = models.BooleanField("Выделить", default=False)
    sort = models.PositiveSmallIntegerField("Порядок", default=0)

    class Meta:
        verbose_name = "Тариф"
        verbose_name_plural = "Тарифы"
        ordering = ["sort", "price_per_hour"]

    def __str__(self) -> str:
        return self.name


class Booking(models.Model):
    STATUS = [
        ("pending", "Ожидает"),
        ("confirmed", "Подтверждена"),
        ("cancelled", "Отменена"),
        ("completed", "Завершена"),
    ]
    # price per hour by zone, MXN-free — BYN
    ZONE_RATE = {"standard": 8, "vip": 16, "tournament": 12, "console": 10}

    guest = models.ForeignKey("accounts.User", on_delete=models.CASCADE, related_name="bookings",
                              verbose_name="Гость")
    seat = models.ForeignKey(Seat, on_delete=models.PROTECT, related_name="bookings", verbose_name="Место")
    zone = models.CharField("Зона", max_length=16, default="standard")
    date = models.DateField("Дата")
    start = models.TimeField("С")
    end = models.TimeField("До")
    players = models.PositiveSmallIntegerField("Игроков", default=1)
    note = models.TextField("Комментарий", blank=True)
    status = models.CharField("Статус", max_length=12, choices=STATUS, default="pending")
    price = models.DecimalField("Стоимость", max_digits=10, decimal_places=2, default=0)
    code = models.CharField("Код брони", max_length=12, unique=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Бронирование"
        verbose_name_plural = "Бронирования"
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["date", "seat"])]

    def __str__(self) -> str:
        return f"{self.code} · {self.seat} · {self.date}"


class ContactMessage(models.Model):
    TOPICS = [
        ("booking", "Бронирование"),
        ("support", "Техподдержка"),
        ("tournament", "Турниры"),
        ("other", "Другое"),
    ]
    name = EncryptedCharField("Имя", max_length=512)
    contact = EncryptedCharField("Контакт", max_length=512)
    topic = models.CharField("Тема", max_length=16, choices=TOPICS, default="support")
    message = EncryptedTextField("Сообщение")
    created_at = models.DateTimeField(auto_now_add=True)
    is_processed = models.BooleanField("Обработано", default=False)

    class Meta:
        verbose_name = "Обращение"
        verbose_name_plural = "Обращения"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Обращение #{self.pk} · {self.get_topic_display()}"


class News(models.Model):
    title = models.CharField("Заголовок", max_length=160)
    slug = models.SlugField("Слаг", unique=True)
    body = models.TextField("Текст")
    published_at = models.DateTimeField("Дата")
    is_published = models.BooleanField("Опубликовано", default=True)

    class Meta:
        verbose_name = "Новость"
        verbose_name_plural = "Новости"
        ordering = ["-published_at"]

    def __str__(self) -> str:
        return self.title


class AuditLog(models.Model):
    """
    Immutable record of security-relevant events.

    Записи связаны хеш-цепочкой (``seq`` → ``prev_hash`` → ``entry_hash``):
    каждая строка подписана HMAC-SHA256 от собственного содержимого и хеша
    предыдущей. Удалить или отредактировать строку незаметно нельзя — при
    проверке цепочка рвётся ровно в месте правки. Ключ подписи берётся из
    ``AUDIT_CHAIN_KEY`` (по умолчанию — ``SECRET_KEY``), то есть не лежит в
    базе: у кого есть дамп БД, тот всё равно не сможет пересобрать цепочку.

    Так делают в Google Cloud Audit Logs и у AWS CloudTrail — журнал должен
    быть доказуемо неизменным, иначе он бесполезен как доказательство.
    """

    event = models.CharField("Событие", max_length=48, db_index=True)
    actor = models.CharField("Кто", max_length=128, blank=True)
    ip = models.GenericIPAddressField("IP", null=True, blank=True)
    details = EncryptedTextField("Детали", blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    # --- tamper-evident chain ---
    seq = models.BigIntegerField("Номер в цепочке", null=True, blank=True, db_index=True)
    prev_hash = models.CharField("Хеш предыдущей", max_length=64, blank=True, default="")
    entry_hash = models.CharField("Хеш записи", max_length=64, blank=True, default="",
                                  db_index=True)

    class Meta:
        verbose_name = "Событие безопасности"
        verbose_name_plural = "Журнал безопасности"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.created_at:%d.%m %H:%M} {self.event}"

    # -- chain ---------------------------------------------------------
    def _payload(self) -> str:
        from core.audit_chain import payload

        return payload(
            seq=self.seq, prev_hash=self.prev_hash, event=self.event,
            actor=self.actor, ip=self.ip, details=self.details,
        )

    def compute_hash(self) -> str:
        from core.audit_chain import sign

        return sign(self._payload())

    def save(self, *args, **kwargs):
        # Уже подписанную строку не пересобираем: иначе правка через админку
        # молча «легализовала» бы изменение.
        if self.entry_hash and not kwargs.get("force_insert"):
            return super().save(*args, **kwargs)

        with transaction.atomic():
            state, _ = AuditChain.objects.select_for_update().get_or_create(
                pk=1, defaults={"seq": 0, "head": ""}
            )
            self.seq = state.seq + 1
            self.prev_hash = state.head or ""
            self.entry_hash = self.compute_hash()
            super().save(*args, **kwargs)
            state.seq = self.seq
            state.head = self.entry_hash
            state.save(update_fields=["seq", "head"])


class AuditChain(models.Model):
    """
    Голова хеш-цепочки журнала — ровно одна строка (pk=1).

    Отдельная таблица нужна, чтобы подпись новой записи и сдвиг головы были
    одной транзакцией под ``SELECT ... FOR UPDATE``. Без блокировки два
    параллельных запроса прочитали бы одинаковый ``head`` и цепочка
    разветвилась бы.
    """

    seq = models.BigIntegerField("Длина цепочки", default=0)
    head = models.CharField("Последний хеш", max_length=64, blank=True, default="")

    class Meta:
        verbose_name = "Голова журнала"
        verbose_name_plural = "Голова журнала"

    def __str__(self) -> str:
        return f"seq={self.seq}"
