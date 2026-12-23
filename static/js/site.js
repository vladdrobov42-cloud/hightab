/* HIGHTAB — global UI behaviour */
(function () {
  'use strict';

  /* CSP-safe submit confirmation: no inline onsubmit handlers in HTML.
     Any form with data-confirm="..." asks before being submitted. */
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!form || !form.getAttribute) return;
    var msg = form.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  /* header shadow on scroll */
  var hdr = document.getElementById('hdr');
  if (hdr) {
    var onScroll = function () {
      hdr.classList.toggle('is-scrolled', window.scrollY > 12);
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
  }

  /* mobile menu */
  var burger = document.getElementById('burger');
  var nav = document.getElementById('nav');
  if (burger && nav) {
    burger.addEventListener('click', function () {
      var open = nav.classList.toggle('is-open');
      burger.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    nav.addEventListener('click', function (e) {
      if (e.target.tagName === 'A') nav.classList.remove('is-open');
    });
  }

  /* terminal typing effect (home page only, desktop only — on phones the
     card is hidden, so running a 16 ms interval there is pure waste) */
  var term = document.getElementById('termBody');
  var desktop = window.matchMedia('(min-width: 761px)');
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  if (term && desktop.matches && !reduceMotion.matches) {
    var lines = [
      '$ hightab status --live',
      '  zone standard ...... 44 seats  [ok]',
      '  zone tournament .... 12 seats  [ok]',
      '  zone vip ...........  3 rooms  [ok]',
      '  ping moscow ........ 6 ms',
      '  free seats ......... ready',
      '$ booking --open'
    ];
    var i = 0;
    var buf = '';
    var type = function () {
      if (i >= lines.length) {
        var cursor = document.createElement('span');
        cursor.textContent = ' _';
        cursor.style.color = '#e5322d';
        term.appendChild(cursor);
        setInterval(function () {
          cursor.style.opacity = cursor.style.opacity === '0' ? '1' : '0';
        }, 600);
        return;
      }
      var line = lines[i];
      var pos = 0;
      var chunk = setInterval(function () {
        pos += 2;
        term.textContent = buf + line.slice(0, pos);
        if (pos >= line.length) {
          clearInterval(chunk);
          buf += line + '\n';
          term.textContent = buf;
          i += 1;
          setTimeout(type, 160);
        }
      }, 16);
    };
    type();
  }

  /* seat map on the home page (built only when the live card is visible) */
  var grid = document.getElementById('seatGrid');
  if (grid) {
    var total = 64;
    var free = parseInt(grid.getAttribute('data-free') || '0', 10);
    var buildSeats = function () {
      if (grid.childNodes.length || !desktop.matches) return;
      var frag = document.createDocumentFragment();
      for (var s = 0; s < total; s++) {
        var cell = document.createElement('i');
        if (s < total - free) cell.className = 'on';
        frag.appendChild(cell);
      }
      grid.appendChild(frag);
    };
    buildSeats();
    if (desktop.addEventListener) desktop.addEventListener('change', buildSeats);
    else if (desktop.addListener) desktop.addListener(buildSeats);
  }

  /* ------------------------------------------------------------------
     Parallax. One passive scroll listener, one rAF per frame, transform
     only (no layout/paint). Phones use their own slower speed profile so
     the effect stays smooth; reduced-motion visitors get none of it.
     Sections opt in with data-parallax.
     ------------------------------------------------------------------ */
  (function () {
    var hero = document.querySelector('.hero');
    var targets = Array.prototype.slice.call(document.querySelectorAll('[data-parallax]'));
    if (!hero && !targets.length) return;

    var phone = window.matchMedia('(max-width:760px)');
    var active = !reduceMotion.matches;
    var ticking = false;
    var anchors = [];
    var wide = { kanji: 0.45, grid: 0.14, glowA: 0.22, glowB: 0.30, fade: 0.55, clamp: 90 };
    var small = { kanji: 0.28, grid: 0.08, glowA: 0.13, glowB: 0.17, fade: 0.38, clamp: 45 };

    function profile() { return phone.matches ? small : wide; }

    function measure() {
      var mult = phone.matches ? 0.7 : 1;
      anchors = targets.map(function (el) {
        return {
          el: el,
          speed: (parseFloat(el.getAttribute('data-parallax')) || 0.15) * mult,
          top: el.getBoundingClientRect().top + window.pageYOffset
        };
      });
    }

    function render() {
      ticking = false;
      if (!active) return;
      var y = window.pageYOffset;
      var s = profile();

      if (hero) {
        var h = hero.offsetHeight || 1;
        var p = Math.min(1, Math.max(0, y / h));
        hero.style.setProperty('--kanji-y', (y * s.kanji).toFixed(1) + 'px');
        hero.style.setProperty('--grid-y', (y * s.grid).toFixed(1) + 'px');
        hero.style.setProperty('--glow-a-y', (y * s.glowA).toFixed(1) + 'px');
        hero.style.setProperty('--glow-b-y', (y * s.glowB).toFixed(1) + 'px');
        hero.style.setProperty('--kanji-fade', (1 - p * s.fade).toFixed(3));
      }

      anchors.forEach(function (a) {
        var d = y + window.innerHeight - a.top;
        if (d < 0 || d > window.innerHeight + a.el.offsetHeight) return;
        var shift = Math.min(s.clamp, Math.max(-s.clamp,
          (y - a.top + window.innerHeight * 0.5) * a.speed));
        a.el.style.setProperty('--shift', shift.toFixed(1) + 'px');
      });
    }

    function onScroll() {
      if (!active || ticking) return;
      ticking = true;
      window.requestAnimationFrame(render);
    }

    function onModeChange() {
      active = !reduceMotion.matches;
      if (active) { measure(); render(); }
      else {
        if (hero) {
          ['--kanji-y', '--grid-y', '--glow-a-y', '--glow-b-y', '--kanji-fade'].forEach(function (v) {
            hero.style.removeProperty(v);
          });
        }
        targets.forEach(function (el) { el.style.removeProperty('--shift'); });
      }
    }

    measure();
    render();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', measure, { passive: true });
    if (phone.addEventListener) {
      phone.addEventListener('change', onModeChange);
      reduceMotion.addEventListener('change', onModeChange);
    } else if (phone.addListener) {
      phone.addListener(onModeChange);
      reduceMotion.addListener(onModeChange);
    }
  })();

  /* Individual snowflakes: every flake gets its own position, size,
     opacity, speed and sideways drift, so the pattern never repeats.
     One DOM pass, CSS animations do the rest. */
  (function () {
    var box = document.getElementById('snow');
    if (!box || reduceMotion.matches) return;
    var count = window.matchMedia('(max-width:760px)').matches ? 20 : 28;
    var frag = document.createDocumentFragment();
    for (var f = 0; f < count; f++) {
      var flake = document.createElement('i');
      flake.style.setProperty('--x', (Math.random() * 100).toFixed(2) + 'vw');
      flake.style.setProperty('--s', (1 + Math.random() * 1.7).toFixed(2) + 'px');
      flake.style.setProperty('--a', (0.14 + Math.random() * 0.24).toFixed(2));
      flake.style.setProperty('--d', (9 + Math.random() * 13).toFixed(2) + 's');
      flake.style.setProperty('--delay', (-Math.random() * 20).toFixed(2) + 's');
      flake.style.setProperty('--drift', ((Math.random() * 2 - 1) * 42).toFixed(1) + 'px');
      frag.appendChild(flake);
    }
    box.appendChild(frag);
  })();

  /* mobile rate cards: expand specs + booking via "Подробнее" */
  var toggles = document.querySelectorAll('.rate__toggle');
  for (var t = 0; t < toggles.length; t++) {
    toggles[t].addEventListener('click', function () {
      var more = this.nextElementSibling;
      var open = more.classList.toggle('is-open');
      this.setAttribute('aria-expanded', open ? 'true' : 'false');
      this.querySelector('.rate__toggle-label').textContent = open ? 'Свернуть' : 'Подробнее';
      this.querySelector('.rate__toggle-sign').textContent = open ? '−' : '+';
    });
  }
})();
