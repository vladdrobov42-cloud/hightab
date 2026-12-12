/* HIGHTAB — global UI behaviour */
(function () {
  'use strict';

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

  /* terminal typing effect (home page only) */
  var term = document.getElementById('termBody');
  if (term && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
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

  /* seat map on the home page */
  var grid = document.getElementById('seatGrid');
  if (grid) {
    var total = 64;
    var free = parseInt(grid.getAttribute('data-free') || '0', 10);
    for (var s = 0; s < total; s++) {
      var cell = document.createElement('i');
      if (s < total - free) cell.className = 'on';
      grid.appendChild(cell);
    }
  }
})();
