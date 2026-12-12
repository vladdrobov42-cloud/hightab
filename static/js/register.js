/* Password strength meter (register page) */
(function () {
  'use strict';
  var pass = document.getElementById('id_password');
  var meter = document.getElementById('pwMeter');
  if (!pass || !meter) return;

  pass.addEventListener('input', function () {
    var v = pass.value;
    var score = 0;
    if (v.length >= 10) score += 30;
    if (/[A-Z]/.test(v)) score += 20;
    if (/[a-z]/.test(v)) score += 15;
    if (/[0-9]/.test(v)) score += 20;
    if (/[^A-Za-z0-9]/.test(v)) score += 15;
    meter.style.width = Math.min(score, 100) + '%';
    meter.style.background = score < 45 ? '#e5322d' : score < 75 ? '#d8b26a' : '#3ddc84';
  });
})();
