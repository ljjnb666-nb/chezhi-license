// CheZhi License — Cloud Login Ambient Particle Ripple Background
// Pure vanilla JS, strict CSP compliant, zero network/storage/form access.
(() => {
  'use strict';

  const canvas = document.getElementById('login-ripple');
  if (!canvas || typeof canvas.getContext !== 'function') return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const darkMQ = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const reduceMQ = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;

  const MAX_RIPPLES = 9;
  const MIN_MOVE_DIST = 18;
  const MIN_MOVE_MS = 32;
  const RIPPLE_LIFE = 1550; // ms
  const WAVE_BAND = 58; // px thickness of wave crest

  let width = 0;
  let height = 0;
  let dpr = 1;
  let spacing = 34;
  let dots = [];
  let ripples = [];
  let rafId = 0;
  let lastPointerX = -9999;
  let lastPointerY = -9999;
  let lastMoveTime = 0;
  let isDark = Boolean(darkMQ && darkMQ.matches);
  let reducedMotion = Boolean(reduceMQ && reduceMQ.matches);

  const palette = () => isDark
    ? {
        base: [218, 226, 238],
        baseAlpha: 0.14,
        glow: [10, 132, 255],
        glowIce: [100, 210, 255],
        ring: 'rgba(100, 210, 255, '
      }
    : {
        base: [110, 118, 132],
        baseAlpha: 0.16,
        glow: [0, 113, 227],
        glowIce: [40, 145, 245],
        ring: 'rgba(0, 113, 227, '
      };

  const buildGrid = () => {
    width = Math.max(1, window.innerWidth || document.documentElement.clientWidth || 1);
    height = Math.max(1, window.innerHeight || document.documentElement.clientHeight || 1);
    dpr = Math.min(2, Math.max(1, window.devicePixelRatio || 1));
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = width + 'px';
    canvas.style.height = height + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    spacing = width < 640 ? 38 : 34;
    const cols = Math.ceil(width / spacing) + 1;
    const rows = Math.ceil(height / spacing) + 1;
    const offsetX = (width - (cols - 1) * spacing) / 2;
    const offsetY = (height - (rows - 1) * spacing) / 2;

    dots = [];
    for (let r = 0; r < rows; r++) {
      const y = offsetY + r * spacing;
      for (let c = 0; c < cols; c++) {
        const x = offsetX + c * spacing;
        dots.push({ x, y });
      }
    }
  };

  const renderFrame = (now) => {
    ctx.clearRect(0, 0, width, height);
    const p = palette();

    // Advance and prune expired ripples
    if (!reducedMotion && ripples.length) {
      ripples = ripples.filter(rp => (now - rp.start) < rp.life);
    }

    // Draw ultra-subtle expanding wave crest rings
    if (!reducedMotion && ripples.length) {
      for (let i = 0; i < ripples.length; i++) {
        const rp = ripples[i];
        const age = Math.min(1, (now - rp.start) / rp.life);
        const eased = 1 - Math.pow(1 - age, 2.2);
        const radius = eased * rp.maxRadius;
        const alpha = (1 - age) * (1 - age) * rp.ringAlpha;
        if (alpha > 0.004 && radius > 4) {
          ctx.beginPath();
          ctx.arc(rp.x, rp.y, radius, 0, Math.PI * 2);
          ctx.strokeStyle = p.ring + alpha.toFixed(4) + ')';
          ctx.lineWidth = 1.15;
          ctx.stroke();
        }
      }
    }

    // Draw responsive dot lattice
    const dotBaseRadius = isDark ? 1.18 : 1.2;
    for (let i = 0; i < dots.length; i++) {
      const dot = dots[i];
      let dx = 0;
      let dy = 0;
      let energy = 0;

      if (!reducedMotion && ripples.length) {
        for (let j = 0; j < ripples.length; j++) {
          const rp = ripples[j];
          const age = Math.min(1, (now - rp.start) / rp.life);
          const eased = 1 - Math.pow(1 - age, 2.2);
          const radius = eased * rp.maxRadius;
          const vx = dot.x - rp.x;
          const vy = dot.y - rp.y;
          const dist = Math.hypot(vx, vy);
          const diff = Math.abs(dist - radius);
          if (diff < WAVE_BAND && dist > 0.001) {
            const crest = Math.cos((diff / WAVE_BAND) * (Math.PI / 2));
            const fade = (1 - age) * (1 - age);
            const strength = crest * crest * fade * rp.power;
            const push = strength * 5.2;
            dx += (vx / dist) * push;
            dy += (vy / dist) * push;
            if (strength > energy) energy = strength;
          }
        }
      }

      const clamped = Math.min(1, energy);
      const r = dotBaseRadius + clamped * 1.45;
      if (clamped > 0.01) {
        const cr = Math.round(p.base[0] + (p.glow[0] - p.base[0]) * clamped + (p.glowIce[0] - p.glow[0]) * clamped * 0.35);
        const cg = Math.round(p.base[1] + (p.glow[1] - p.base[1]) * clamped + (p.glowIce[1] - p.glow[1]) * clamped * 0.35);
        const cb = Math.round(p.base[2] + (p.glow[2] - p.base[2]) * clamped + (p.glowIce[2] - p.glow[2]) * clamped * 0.35);
        const a = p.baseAlpha + clamped * (isDark ? 0.56 : 0.48);
        ctx.fillStyle = `rgba(${cr},${cg},${cb},${a.toFixed(3)})`;
      } else {
        ctx.fillStyle = `rgba(${p.base[0]},${p.base[1]},${p.base[2]},${p.baseAlpha})`;
      }

      ctx.beginPath();
      ctx.arc(dot.x + dx, dot.y + dy, r, 0, Math.PI * 2);
      ctx.fill();
    }
  };

  const stopLoop = () => {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  const tick = (now) => {
    rafId = 0;
    renderFrame(now);
    if (!document.hidden && !reducedMotion && ripples.length > 0) {
      rafId = requestAnimationFrame(tick);
    }
  };

  const wakeLoop = () => {
    if (document.hidden || reducedMotion || rafId) return;
    rafId = requestAnimationFrame(tick);
  };

  const spawnRipple = (x, y, power, maxRadius, ringAlpha) => {
    if (reducedMotion || document.hidden) return;
    if (ripples.length >= MAX_RIPPLES) {
      ripples.shift();
    }
    ripples.push({
      x,
      y,
      start: performance.now(),
      life: RIPPLE_LIFE,
      power,
      maxRadius,
      ringAlpha
    });
    wakeLoop();
  };

  const onPointerMove = (e) => {
    if (reducedMotion) return;
    const now = performance.now();
    if (now - lastMoveTime < MIN_MOVE_MS) return;
    const dist = Math.hypot(e.clientX - lastPointerX, e.clientY - lastPointerY);
    if (dist < MIN_MOVE_DIST) return;
    lastPointerX = e.clientX;
    lastPointerY = e.clientY;
    lastMoveTime = now;
    const baseRadius = Math.min(340, Math.max(190, Math.min(width, height) * 0.34));
    spawnRipple(e.clientX, e.clientY, 0.78, baseRadius, isDark ? 0.14 : 0.11);
  };

  const onPointerDown = (e) => {
    if (reducedMotion) return;
    // Never call preventDefault() so form focus/clicks remain untouched.
    const baseRadius = Math.min(460, Math.max(250, Math.min(width, height) * 0.48));
    spawnRipple(e.clientX, e.clientY, 1.0, baseRadius, isDark ? 0.22 : 0.17);
  };

  const onResize = () => {
    buildGrid();
    renderFrame(performance.now());
  };

  const onVisibilityChange = () => {
    if (document.hidden) {
      stopLoop();
    } else if (ripples.length > 0 && !reducedMotion) {
      wakeLoop();
    } else {
      renderFrame(performance.now());
    }
  };

  const onThemeChange = (e) => {
    isDark = Boolean(e.matches);
    renderFrame(performance.now());
  };

  const onReduceChange = (e) => {
    reducedMotion = Boolean(e.matches);
    if (reducedMotion) {
      ripples = [];
      stopLoop();
    }
    renderFrame(performance.now());
  };

  window.addEventListener('pointermove', onPointerMove, { passive: true });
  window.addEventListener('pointerdown', onPointerDown, { passive: true });
  window.addEventListener('resize', onResize, { passive: true });
  document.addEventListener('visibilitychange', onVisibilityChange);
  if (darkMQ && typeof darkMQ.addEventListener === 'function') {
    darkMQ.addEventListener('change', onThemeChange);
  }
  if (reduceMQ && typeof reduceMQ.addEventListener === 'function') {
    reduceMQ.addEventListener('change', onReduceChange);
  }

  buildGrid();
  renderFrame(performance.now());
})();
