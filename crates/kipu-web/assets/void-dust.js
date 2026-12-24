// SPDX-License-Identifier: Apache-2.0
/*
 * void-dust.js  (no dependencies)
 *
 * "Void Dust" block background: a FIXED pattern of soft dust clouds in near-black violet.
 * Nothing travels. Every block fades up and down in place on its own very slow cycle.
 * Four tones including the background, single-size square blocks, no white.
 *
 * Defaults match the chosen design: block = 4 px, speed = 0.3x.
 *
 * Usage:
 *   <canvas id="bg"></canvas>
 *   <style>
 *     #bg{position:fixed;inset:0;width:100%;height:100%;z-index:-1;pointer-events:none}
 *   </style>
 *   <script type="module">
 *     import { mountVoidDust } from './void-dust.js';
 *     const bg = mountVoidDust(document.getElementById('bg'));
 *     // bg.setSpeed(0.3); bg.destroy();
 *   </script>
 *
 * The canvas is drawn at low resolution (one canvas pixel = one block) and scaled up
 * with image-rendering: pixelated, so every block is exactly `block` CSS px.
 */

const BAYER = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]].map(r => r.map(v => v / 16));

// Deterministic per-block hash in [0,1): gives each block a stable random phase and rate.
const hf = (i, k, s) => {
  let x = Math.imul(i + 1, 374761393) ^ Math.imul(k + 1, 668265263) ^ Math.imul(s + 1, 2246822519);
  x = Math.imul(x ^ x >>> 15, 2246822519);
  x = Math.imul(x ^ x >>> 13, 3266489917);
  return ((x ^ x >>> 16) >>> 0) / 4294967296;
};
const rgb = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

export function mountVoidDust(canvas, opts = {}) {
  const o = {
    block: 4,            // CSS px per block
    speed: 0.3,          // fade speed multiplier
    fps: 30,             // redraw rate cap; plenty at this speed and cheap on CPU
    gain: 4.6,           // overall brightness of the pattern
    // background first, then three dust tones (low contrast on purpose)
    palette: ['#07061a', '#0d0b2b', '#15133f', '#1f1c57'],
    ...opts,
  };
  const pal = o.palette.map(rgb);
  const ctx = canvas.getContext('2d');
  const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;
  canvas.style.imageRendering = 'pixelated';

  let w = 0, h = 0, B, Ph, Wt, img, t = 0, last = 0, raf = 0, onScreen = true, dead = false;

  function build() {
    const r = canvas.getBoundingClientRect();
    w = Math.max(8, Math.ceil(r.width / o.block));
    h = Math.max(8, Math.ceil(r.height / o.block));
    canvas.width = w; canvas.height = h;
    B = new Float32Array(w * h); Ph = new Float32Array(w * h); Wt = new Float32Array(w * h);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        // fixed dust pattern (coordinates are in block units)
        const v = (Math.sin(x * .03 + 1) + Math.sin(y * .05 + 2) + Math.sin((x + y) * .025) +
                   Math.sin(Math.hypot(x - w / 2, y - h / 2) * .04)) / 8 + .5;
        const k = y * w + x;
        B[k] = clamp(v * v * 1.1, 0, 1.3);
        Ph[k] = hf(x, y, 3) * 6.283;          // each block's own phase
        Wt[k] = .25 + .25 * hf(x, y, 4);      // each block's own fade rate
      }
    }
    img = ctx.createImageData(w, h);
    render();
  }

  function render() {
    const d = img.data;
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const k = y * w + x;
        const f = (Math.sin(t * Wt[k] + Ph[k]) + 1) / 2;
        const e = .3 + .7 * f;
        const l = clamp(Math.floor(B[k] * e * o.gain + BAYER[y & 3][x & 3] - .45), 0, 3);
        const c = pal[l], m = k * 4;
        d[m] = c[0]; d[m + 1] = c[1]; d[m + 2] = c[2]; d[m + 3] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);
  }

  function tick(now) {
    if (dead) return;
    raf = requestAnimationFrame(tick);
    if (!onScreen || document.hidden) { last = now; return; }
    const gap = now - last;
    if (gap < 1000 / o.fps) return;
    t += Math.min(.25, gap / 1000) * o.speed;
    last = now;
    render();
  }

  const ro = new ResizeObserver(() => build());
  ro.observe(canvas);
  const io = new IntersectionObserver(es => { onScreen = es[0].isIntersecting; });
  io.observe(canvas);
  build();
  if (!reduceMotion) raf = requestAnimationFrame(t0 => { last = t0; tick(t0); });

  return {
    setSpeed(s) { o.speed = s; },
    destroy() { dead = true; cancelAnimationFrame(raf); ro.disconnect(); io.disconnect(); },
  };
}
