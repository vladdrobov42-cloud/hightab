from django.apps import apps
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.utils.html import format_html

from core import crypto

from core.models import SecurityBan

admin.site.site_header = "HIGHTAB · Панель управления"
admin.site.site_title = "HIGHTAB Admin"
admin.site.index_title = "Клуб"


class RoleAdminMixin:
    """
    Ограничение админки по роли, а не по флагам модели.

    Django по умолчанию даёт любому ``is_staff`` полный доступ ко всем
    разделам. Для клуба это слишком грубо: менеджеру нужны брони и места,
    но не журнал безопасности и не тарифы; поддержке — только чтение.
    Пара атрибутов на классе описывает это без правки каждого метода.
    """

    capability_view = "view_bookings"
    capability_edit = "edit_bookings"

    def _allowed(self, request, capability):
        user = request.user
        if not user.is_active or not user.is_staff:
            return False
        # Суперпользователь Django не обходится: роль остаётся источником
        # истины, иначе один забытый флаг открывает всё.
        return user.can(capability)

    def has_module_permission(self, request):
        return self._allowed(request, self.capability_view)

    def has_view_permission(self, request, obj=None):
        return self._allowed(request, self.capability_view)

    def has_add_permission(self, request):
        return self._allowed(request, self.capability_edit)

    def has_change_permission(self, request, obj=None):
        return self._allowed(request, self.capability_edit)

    def has_delete_permission(self, request, obj=None):
        return self._allowed(request, self.capability_edit)


@admin.register(get_user_model())
class UserAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "view_users"
    capability_edit = "edit_users"
    list_display = ("nickname", "email_masked", "phone_masked", "role", "balance",
                    "is_active", "is_staff", "created_at")
    list_filter = ("role", "is_active", "is_staff", "is_superuser")
    search_fields = ("nickname", "email_index")
    ordering = ("-created_at",)
    readonly_fields = ("email_index", "created_at", "last_login", "last_login_ip",
                       "is_banned", "banned_at", "ban_reason")
    fieldsets = (
        ("Профиль", {"fields": ("nickname", "email", "phone", "age", "favourite_game")}),
        ("Клуб", {"fields": ("balance", "role", "is_active", "is_staff", "is_superuser")}),
        ("Безопасность", {"fields": ("email_index", "last_login_ip", "last_login", "failed_logins",
                                     "locked_until", "is_banned", "banned_at", "ban_reason")}),
        ("Служебное", {"fields": ("created_at", "groups", "user_permissions", "password")}),
    )

    def get_fieldsets(self, request, obj=None):
        """
        Хеш пароля — секрет даже внутри компании.

        Django показывает поля «только на чтение» обычным текстом, поэтому
        ``password`` в fieldsets означало, что support (у которого есть
        ``view_users``, но нет ``edit_users``) видел argon2-хеш в карточке
        гостя. Для нередактора убираем поле целиком.
        """
        if obj and not self.has_change_permission(request, obj):
            base = [
                ("Профиль", {"fields": ("nickname", "email", "phone", "age", "favourite_game")}),
                ("Клуб", {"fields": ("balance", "role", "is_active", "is_staff", "is_superuser")}),
                ("Безопасность", {"fields": ("email_index", "last_login_ip", "last_login",
                                             "failed_logins", "locked_until",
                                             "is_banned", "banned_at", "ban_reason")}),
                ("Служебное", {"fields": ("created_at", "groups", "user_permissions")}),
            ]
            return base
        return super().get_fieldsets(request, obj)

    @admin.display(description="Email")
    def email_masked(self, obj):
        return crypto.mask_email(obj.email)

    @admin.display(description="Телефон")
    def phone_masked(self, obj):
        return crypto.mask_phone(obj.phone)


class BookingAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "view_bookings"
    capability_edit = "edit_bookings"
    list_display = ("id", "guest", "seat", "date", "start", "end", "status", "price", "created_at")
    list_filter = ("status", "date", "zone")
    search_fields = ("guest__nickname",)
    date_hierarchy = "date"
    actions = ("confirm", "cancel", "complete")

    def _audit_bulk(self, request, queryset, new_status):
        """Массовые действия тоже пишутся в журнал — иначе они бесследны."""
        from club.models import AuditLog

        AuditLog.objects.create(
            event="admin_bulk_status",
            actor=(request.user.nickname or "")[:120],
            details=f"{queryset.count()} bookings -> {new_status}"[:400],
        )
        queryset.update(status=new_status)

    @admin.action(description="Подтвердить выбранные")
    def confirm(self, request, queryset):
        if not self._allowed(request, "edit_bookings"):
            return
        self._audit_bulk(request, queryset, "confirmed")

    @admin.action(description="Отменить выбранные")
    def cancel(self, request, queryset):
        if not self._allowed(request, "edit_bookings"):
            return
        self._audit_bulk(request, queryset, "cancelled")

    @admin.action(description="Завершить выбранные")
    def complete(self, request, queryset):
        if not self._allowed(request, "edit_bookings"):
            return
        self._audit_bulk(request, queryset, "completed")


@admin.register(SecurityBan)
class SecurityBanAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "view_security"
    capability_edit = "view_security"
    list_display = ("scope", "label", "reason", "is_current", "hits",
                    "created_at", "expires_at")
    list_filter = ("scope", "is_active")
    readonly_fields = ("key", "label", "reason", "hits", "created_at", "last_hit_at")
    actions = ("lift_ban",)

    @admin.display(boolean=True, description="Действует")
    def is_current(self, obj):
        return obj.is_current

    @admin.action(description="Снять выбранные баны")
    def lift_ban(self, request, queryset):
        from core.bans import unban

        for row in queryset:
            unban(row, actor=request.user.nickname or str(request.user.pk))
