from django.contrib import admin

from core.admin import BookingAdmin, RoleAdminMixin, UserAdmin  # noqa: F401  (registers User)
from club.models import AuditLog, Booking, ContactMessage, News, Seat, Tariff


@admin.register(Seat)
class SeatAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "view_seats"
    capability_edit = "edit_seats"
    list_display = ("number", "zone", "cpu", "gpu", "monitor", "is_active")
    list_filter = ("zone", "is_active")
    search_fields = ("number", "cpu", "gpu")
    ordering = ("number",)


@admin.register(Tariff)
class TariffAdmin(RoleAdminMixin, admin.ModelAdmin):
    # Тарифы — деньги, поэтому смотреть может менеджер, менять только владелец.
    capability_view = "view_seats"
    capability_edit = "edit_tariffs"
    list_display = ("name", "code", "price_per_hour", "highlight", "sort")
    list_editable = ("price_per_hour", "highlight", "sort")
    ordering = ("sort", "price_per_hour")


@admin.register(Booking)
class _BookingAdmin(BookingAdmin):
    pass


@admin.register(ContactMessage)
class ContactMessageAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "view_messages"
    capability_edit = "edit_messages"
    list_display = ("id", "name", "topic", "created_at", "is_processed")
    list_filter = ("topic", "is_processed")
    search_fields = ("name",)
    readonly_fields = ("created_at",)


@admin.register(News)
class NewsAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "edit_news"
    capability_edit = "edit_news"
    list_display = ("title", "published_at", "is_published")
    list_filter = ("is_published",)
    prepopulated_fields = {"slug": ("title",)}


@admin.register(AuditLog)
class AuditLogAdmin(RoleAdminMixin, admin.ModelAdmin):
    capability_view = "view_audit"
    list_display = ("created_at", "event", "actor", "ip")
    list_filter = ("event",)
    search_fields = ("actor", "ip")
    readonly_fields = ("event", "actor", "ip", "details", "created_at")

    # Журнал неизменяем по определению: прав на запись нет ни у кого, включая
    # владельца. Это не настройка роли, а свойство самой сущности.
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
