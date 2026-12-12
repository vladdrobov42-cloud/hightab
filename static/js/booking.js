/* Booking page: live price preview + free slot lookup */
(function () {
  'use strict';

  var form = document.getElementById('bookForm');
  if (!form) return;

  var seat = form.querySelector('#id_seat');
  var date = form.querySelector('#id_date');
  var start = form.querySelector('#id_start');
  var duration = form.querySelector('#id_duration');
  var preview = document.getElementById('pricePreview');
  var slotList = document.getElementById('slotList');
  var slotDate = document.getElementById('slotDate');

  var RATES = { standard: 8, vip: 16, tournament: 12, console: 10 };

  function zoneOf(option) {
    if (!option) return 'standard';
    var text = (option.textContent || '').toLowerCase();
    if (text.indexOf('vip') !== -1) return 'vip';
    if (text.indexOf('турнир') !== -1 || text.indexOf('tournament') !== -1) return 'tournament';
    if (text.indexOf('консол') !== -1 || text.indexOf('console') !== -1) return 'console';
    return 'standard';
  }

  function updatePrice() {
    if (!preview) return;
    var hours = parseInt(duration.value || '1', 10);
    var rate = RATES[zoneOf(seat.options[seat.selectedIndex])] || 8;
    preview.querySelector('b').textContent = rate * hours + ' BYN';
  }

  [seat, duration].forEach(function (el) {
    if (el) el.addEventListener('change', updatePrice);
  });
  updatePrice();

  function renderSlots(busy, seats) {
    if (!slotList) return;
    slotList.innerHTML = '';
    var hours = [];
    for (var h = 10; h < 24; h++) hours.push(h);
    var busyHours = busy
      .filter(function (b) { return String(b.seat) === String(seat.value); })
      .map(function (b) { return parseInt(b.start, 10); });

    hours.forEach(function (h) {
      var chip = document.createElement('span');
      chip.className = 'slot' + (busyHours.indexOf(h) !== -1 ? ' busy' : '');
      chip.textContent = (h < 10 ? '0' : '') + h + ':00';
      slotList.appendChild(chip);
    });

    if (!seats.length) {
      slotList.innerHTML = '<span class="muted">Нет данных</span>';
    }
  }

  function loadSlots() {
    if (!date || !seat || !seat.value) return;
    if (slotDate) slotDate.textContent = date.value;
    var url = '/api/slots/?date=' + encodeURIComponent(date.value) + '&zone=' + encodeURIComponent(zoneOf(seat.options[seat.selectedIndex]));
    fetch(url, { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
      .then(function (data) { renderSlots(data.busy || [], data.seats || []); })
      .catch(function () {
        if (slotList) slotList.innerHTML = '<span class="muted">Не удалось загрузить слоты</span>';
      });
  }

  [seat, date].forEach(function (el) {
    if (el) el.addEventListener('change', loadSlots);
  });
  loadSlots();
})();
