// SPDX-License-Identifier: Apache-2.0
/*
 * Particle field behind the landing page, from the header down to the footer: four depth layers of drifting light that lean
 * away from the pointer. Vanilla JavaScript, same-origin, loaded with `defer` on the landing
 * page only. Decoration only: the canvas is aria-hidden and ignores the pointer, one still frame
 * is drawn when the visitor prefers reduced motion, and the loop stops when the tab is hidden.
 * Colours come from the --hero-deep, --hero-mid and --hero-light custom properties, so the field
 * follows the light and dark themes; the seed is fixed, so every load looks the same.
 */
(function () {
  "use strict";

  var TAU = Math.PI * 2;
  var MAX_DPR = 2;
  var canvas = document.querySelector("canvas[data-particles]");
  var ctx = canvas && canvas.getContext && canvas.getContext("2d");
  if (!canvas || !ctx) {
    return;
  }
  var hero = canvas.parentElement;
  var root = document.documentElement;
  var still =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var pointer = { mx: 0.5, my: 0.4, px: 0.5, py: 0.4 };
  var state = { w: 0, h: 0, parts: null, tone: null, t: 0, last: 0, raf: 0, visible: true };

  // Park-Miller: the same seed gives the same field.
  function seeded(seed) {
    return function () {
      seed = (seed * 16807) % 2147483647;
      return seed / 2147483647;
    };
  }

  function wrap(value, modulo) {
    return ((value % modulo) + modulo) % modulo;
  }

  function channels(hex) {
    var digits = hex.trim().replace("#", "");
    return [0, 2, 4].map(function (i) {
      return parseInt(digits.slice(i, i + 2), 16) || 0;
    });
  }

  function rgba(rgb, alpha) {
    return "rgba(" + rgb.join(",") + "," + alpha + ")";
  }

  function luminance(rgb) {
    return (0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]) / 255;
  }

  function readTone() {
    var style = window.getComputedStyle(canvas);
    var deep = channels(style.getPropertyValue("--hero-deep"));
    return {
      deep: deep,
      mid: channels(style.getPropertyValue("--hero-mid")),
      light: channels(style.getPropertyValue("--hero-light")),
      // Light adds up to white on a dark ground; on a pale ground the dots are painted over it.
      blend: luminance(deep) < 0.5 ? "lighter" : "source-over",
      boost: luminance(deep) < 0.5 ? 1 : 1.6,
    };
  }

  function makeParticles(w, h) {
    var r = seeded(11);
    var m = Math.min(w, h) / 900;
    function make(count, build) {
      var list = [];
      for (var i = 0; i < count; i += 1) {
        list.push(build());
      }
      return list;
    }
    return {
      far: make(18, function () {
        return { fx: r(), fy: r(), r: (40 + r() * 80) * m, a: 0.05 + r() * 0.08, sp: 0.05 + r() * 0.1, ph: r() * 6.3 };
      }),
      mid: make(45, function () {
        return { x: r() * w, y: r() * h, r: (2 + r() * 3) * m, s: (8 + r() * 14) * m, ph: r() * 6.3 };
      }),
      near: make(130, function () {
        return {
          x: r() * w,
          y: r() * h,
          r: (0.6 + r() * 1.4) * Math.max(m, 0.6),
          s: (22 + r() * 60) * m,
          wob: 0.4 + r() * 0.9,
          ph: r() * 6.3,
          a: 0.45 + r() * 0.5,
        };
      }),
      fg: make(3, function () {
        return { x: r() * w, y: r() * h, r: (160 + r() * 140) * m, s: (70 + r() * 60) * m, a: 0.035 + r() * 0.035 };
      }),
    };
  }

  function soft(x, y, radius, alpha, tone) {
    var g = ctx.createRadialGradient(x, y, 0, x, y, radius);
    g.addColorStop(0, rgba(tone.light, Math.min(1, alpha * tone.boost)));
    g.addColorStop(1, rgba(tone.light, 0));
    ctx.fillStyle = g;
    ctx.fillRect(x - radius, y - radius, radius * 2, radius * 2);
  }

  function paintGround(w, h, tone) {
    ctx.globalCompositeOperation = "source-over";
    ctx.globalAlpha = 1;
    ctx.fillStyle = rgba(tone.deep, 1);
    ctx.fillRect(0, 0, w, h);
    var wash = ctx.createLinearGradient(0, 0, 0, h);
    wash.addColorStop(0, rgba(tone.mid, 0.9));
    wash.addColorStop(0.75, rgba(tone.mid, 0));
    ctx.fillStyle = wash;
    ctx.fillRect(0, 0, w, h);
  }

  function paintVignette(w, h, tone) {
    ctx.globalCompositeOperation = "source-over";
    var v = ctx.createRadialGradient(w * 0.5, h * 0.45, Math.min(w, h) * 0.25, w * 0.5, h * 0.45, Math.max(w, h) * 0.75);
    v.addColorStop(0, rgba(tone.deep, 0));
    v.addColorStop(1, rgba(tone.deep, 0.7));
    ctx.fillStyle = v;
    ctx.fillRect(0, 0, w, h);
  }

  function paintLayers(w, h, tone, t, px, py) {
    var p = state.parts;
    ctx.globalCompositeOperation = tone.blend;
    p.far.forEach(function (b) {
      soft(
        w * b.fx + Math.sin(t * b.sp + b.ph) * w * 0.07 - px * 20,
        h * b.fy + Math.cos(t * b.sp * 0.8 + b.ph) * h * 0.07 - py * 12,
        b.r,
        b.a,
        tone
      );
    });
    p.mid.forEach(function (b) {
      soft(wrap(b.x + t * b.s - px * 40, w + 40) - 20, b.y + Math.sin(t * 0.5 + b.ph) * 8 - py * 24, b.r * 3, 0.2, tone);
    });
    ctx.fillStyle = rgba(tone.light, 0.85);
    p.near.forEach(function (b) {
      ctx.globalAlpha = Math.min(1, b.a * tone.boost * (0.75 + 0.25 * Math.sin(t * 2 + b.ph)));
      ctx.beginPath();
      ctx.arc(wrap(b.x + t * b.s - px * 90, w + 20) - 10, b.y + Math.sin(t * b.wob + b.ph) * 7 - py * 50, b.r, 0, TAU);
      ctx.fill();
    });
    ctx.globalAlpha = 1;
    p.fg.forEach(function (b) {
      soft(wrap(b.x + t * b.s - px * 160, w + b.r * 2) - b.r, b.y - py * 80, b.r, b.a, tone);
    });
  }

  function draw() {
    var tone = state.tone;
    paintGround(state.w, state.h, tone);
    paintLayers(state.w, state.h, tone, state.t, pointer.px - 0.5, pointer.py - 0.5);
    paintVignette(state.w, state.h, tone);
  }

  // The field is as wide as the page body and as tall as the window at most: a long list under it
  // does not make the canvas (and the work to repaint it) grow with the list.
  function fieldWidth() {
    return Math.max(8, hero.clientWidth);
  }

  function fieldHeight() {
    return Math.max(8, Math.min(hero.clientHeight, window.innerHeight));
  }

  function resize() {
    var dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR);
    var w = fieldWidth();
    var h = fieldHeight();
    canvas.style.height = h + "px";
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    state.w = w;
    state.h = h;
    state.parts = makeParticles(w, h);
    state.tone = readTone();
    draw();
  }

  function frame(now) {
    var dt = state.last ? Math.min(64, now - state.last) : 16;
    state.last = now;
    state.t += dt / 1000;
    pointer.px += (pointer.mx - pointer.px) * 0.04;
    pointer.py += (pointer.my - pointer.py) * 0.04;
    draw();
    state.raf = window.requestAnimationFrame(frame);
  }

  function start() {
    if (!still && !state.raf && !document.hidden && state.visible) {
      state.last = 0;
      state.raf = window.requestAnimationFrame(frame);
    }
  }

  function stop() {
    window.cancelAnimationFrame(state.raf);
    state.raf = 0;
  }

  function retone() {
    state.tone = readTone();
    if (still) {
      draw();
    }
  }

  // The field covers the whole page body, which grows and shrinks with the list on it.
  if (window.ResizeObserver) {
    new ResizeObserver(function () {
      if (Math.abs(fieldWidth() - state.w) > 1 || Math.abs(fieldHeight() - state.h) > 1) {
        resize();
      }
    }).observe(hero);
  }
  window.addEventListener("resize", resize);
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) {
      stop();
    } else {
      start();
    }
  });
  if (!still) {
    hero.addEventListener("pointermove", function (event) {
      var box = hero.getBoundingClientRect();
      pointer.mx = (event.clientX - box.left) / Math.max(1, box.width);
      pointer.my = (event.clientY - box.top) / Math.max(1, box.height);
    });
  }
  // The theme toggle and the system setting both change the custom properties.
  new MutationObserver(retone).observe(root, { attributes: true, attributeFilter: ["data-theme"] });
  if (window.matchMedia) {
    var scheme = window.matchMedia("(prefers-color-scheme: dark)");
    if (scheme.addEventListener) {
      scheme.addEventListener("change", retone);
    }
  }
  // Nothing is painted while the field is scrolled out of view.
  if (window.IntersectionObserver) {
    new IntersectionObserver(function (items) {
      state.visible = items[items.length - 1].isIntersecting;
      if (state.visible) {
        start();
      } else {
        stop();
      }
    }).observe(canvas);
  }
  resize();
  start();
})();
