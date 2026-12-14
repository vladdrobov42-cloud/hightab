from django.db import migrations, models
import django.db.models.deletion
import django.utils.timezone


class Migration(migrations.Migration):
    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="SecurityBan",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("scope", models.CharField(
                    choices=[("ip", "IP"), ("subnet", "Подсеть"), ("user", "Аккаунт")],
                    db_index=True, max_length=8, verbose_name="Тип")),
                ("key", models.CharField(db_index=True, max_length=64,
                                         unique=True, verbose_name="Ключ (HMAC)")),
                ("label", models.CharField(blank=True, max_length=120,
                                           verbose_name="Маскированный адрес")),
                ("reason", models.CharField(blank=True, max_length=200,
                                            verbose_name="Причина")),
                ("created_at", models.DateTimeField(auto_now_add=True,
                                                    verbose_name="Создан")),
                ("expires_at", models.DateTimeField(blank=True, db_index=True, null=True,
                                                    verbose_name="Истекает")),
                ("last_hit_at", models.DateTimeField(blank=True, null=True,
                                                     verbose_name="Последняя попытка")),
                ("hits", models.PositiveIntegerField(default=0,
                                                     verbose_name="Попыток")),
                ("is_active", models.BooleanField(db_index=True, default=True,
                                                  verbose_name="Действует")),
                ("revoked_at", models.DateTimeField(blank=True, null=True,
                                                    verbose_name="Снят")),
                ("revoked_by", models.CharField(blank=True, max_length=120,
                                                verbose_name="Снял")),
            ],
            options={
                "verbose_name": "Бан безопасности",
                "verbose_name_plural": "Баны безопасности",
                "ordering": ["-created_at"],
                "indexes": [models.Index(fields=["is_active", "expires_at"],
                                         name="core_securi_is_acti_5a1531_idx")],
            },
        ),
    ]
