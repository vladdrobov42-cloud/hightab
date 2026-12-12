from django import forms
from django.utils import timezone

from club.models import Booking, Seat

HOURS = [(f"{h:02d}:00", f"{h:02d}:00") for h in range(10, 24)]


class BookingForm(forms.ModelForm):
    date = forms.DateField(widget=forms.DateInput(attrs={"type": "date"}))
    start = forms.ChoiceField(choices=HOURS, widget=forms.Select())
    duration = forms.ChoiceField(
        label="Длительность",
        choices=[(1, "1 час"), (2, "2 часа"), (3, "3 часа"), (4, "4 часа"), (6, "6 часов")],
        widget=forms.Select(),
    )

    class Meta:
        model = Booking
        fields = ["seat", "zone", "date", "start", "players", "note"]
        widgets = {
            "note": forms.Textarea(attrs={"rows": 3, "placeholder": "Например: нужна мышь меньшего размера"}),
            "zone": forms.HiddenInput(),
            "seat": forms.Select(),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["seat"].queryset = Seat.objects.filter(is_active=True)
        self.fields["seat"].label = "Место"
        self.fields["seat"].empty_label = "Выберите место"
        self.fields["zone"].required = False
        self.fields["players"].initial = 1
        self.fields["date"].initial = timezone.localdate()

    def clean_date(self):
        value = self.cleaned_data["date"]
        today = timezone.localdate()
        if value < today:
            raise forms.ValidationError("Нельзя бронировать в прошлом")
        if (value - today).days > 30:
            raise forms.ValidationError("Бронирование открыто на 30 дней вперёд")
        return value

    def clean(self):
        data = super().clean()
        seat = data.get("seat")
        start = data.get("start")
        duration = data.get("duration")
        if not seat or not start or not duration:
            return data
        start_hour = int(str(start).split(":")[0])
        duration = int(duration)
        end_hour = start_hour + duration
        if end_hour > 24:
            self.add_error("duration", "Клуб работает до 02:00 — сократите длительность")
            return data
        data["end"] = f"{end_hour % 24:02d}:00"
        data["zone"] = seat.zone
        # overlap check (SQL parameters are bound by the ORM -> injection safe)
        clash = (
            Booking.objects.filter(seat=seat, date=data["date"])
            .exclude(status="cancelled")
            .filter(start__lt=data["end"], end__gt=start)
        )
        if clash.exists():
            self.add_error("seat", "Это место занято в выбранное время — выберите другое")
        return data

    def save(self, guest, commit=True):
        booking = super().save(commit=False)
        booking.guest = guest
        booking.zone = booking.seat.zone
        booking.end = self.cleaned_data["end"]
        hours = int(self.cleaned_data["duration"])
        rate = Booking.ZONE_RATE.get(booking.zone, 8)
        booking.price = rate * hours
        if not booking.code:
            from club.utils import generate_booking_code

            booking.code = generate_booking_code()
        if commit:
            booking.save()
        return booking


class ContactForm(forms.Form):
    TOPICS = [
        ("booking", "Бронирование"),
        ("support", "Техподдержка"),
        ("tournament", "Турниры"),
        ("other", "Другое"),
    ]
    name = forms.CharField(max_length=80, label="Имя")
    contact = forms.CharField(
        max_length=120, label="Телефон или email",
        widget=forms.TextInput(attrs={"placeholder": "+375... или you@mail.com"}),
    )
    topic = forms.ChoiceField(choices=TOPICS, label="Тема")
    message = forms.CharField(max_length=2000, widget=forms.Textarea(attrs={"rows": 5}), label="Сообщение")
    website = forms.CharField(required=False, widget=forms.HiddenInput)

    def clean_website(self):
        if self.cleaned_data.get("website"):
            raise forms.ValidationError("Спам обнаружен")
        return ""
