"""
Проверка целостности журнала безопасности.

Запускается по cron раз в сутки и возвращает ненулевой код выхода, если
цепочка порвана — тогда любой монитор (healthcheck, CI, systemd) поднимет
тревогу. Молчаливый журнал хуже отсутствующего: он создаёт ложную
уверенность.
"""
from django.core.management.base import BaseCommand

from club.models import AuditLog
from core.audit_chain import verify


class Command(BaseCommand):
    help = "Проверить HMAC-цепочку журнала аудита"

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit", type=int, default=5000,
            help="Сколько последних подписанных записей проверить (по умолчанию 5000)",
        )

    def handle(self, *args, **options):
        result = verify(limit=options["limit"])
        total = AuditLog.objects.count()

        if result["ok"]:
            self.stdout.write(self.style.SUCCESS(
                f"Журнал целый: проверено {result['checked']} из {total} записей"
                + (f", без подписи {result['unsigned']}" if result["unsigned"] else "")
            ))
            return

        self.stderr.write(self.style.ERROR(
            f"ЦЕЛОСТНОСТЬ ЖУРНАЛА НАРУШЕНА на записи seq={result['broken_at']}: "
            f"{result['reason']}. Всё, что новее, считать недостоверным."
        ))
        raise SystemExit(2)
