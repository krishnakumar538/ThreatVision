/* ThreatVision 3D Black Hole Portal Transition for Auth Pages
 * Plays a spinning event horizon + accretion disk vortex when signing in,
 * creating an account, or switching between auth pages.
 * Respects prefers-reduced-motion and handles browser back/bfcache cleanly.
 */

(function initBlackHoleTransition() {
  const reducedMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const DURATION_MS = 920;
  const ENTER_KEY = 'tv_bh_entering';

  let active = false;
  let overlay = null;
  let canvas = null;
  let ctx = null;
  let animId = null;

  function ensureOverlay() {
    if (overlay) return overlay;
    overlay = document.createElement('div');
    overlay.id = 'tv-blackhole-overlay';
    overlay.className = 'tv-blackhole-overlay';
    overlay.setAttribute('aria-hidden', 'true');

    canvas = document.createElement('canvas');
    canvas.className = 'tv-blackhole-canvas';
    overlay.appendChild(canvas);
    document.body.appendChild(overlay);

    ctx = canvas.getContext('2d');
    return overlay;
  }

  function resizeCanvas() {
    if (!canvas || !ctx) return { w: window.innerWidth, h: window.innerHeight };
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = window.innerWidth;
    const h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { w, h };
  }

  function playBlackHole(onComplete, mode = 'enter') {
    if (reducedMotion || active) {
      if (onComplete) onComplete();
      return;
    }
    active = true;
    const ov = ensureOverlay();
    const { w, h } = resizeCanvas();
    const cx = w * 0.5;
    const cy = h * 0.5;
    const maxR = Math.hypot(w, h) * 0.6;
    const card = document.querySelector('.tv-auth-card');

    ov.classList.add('active');
    if (mode === 'enter' && card) {
      card.classList.add('tv-bh-suck');
    }

    // Seed spiraling gravitational particles pulled into the singularity
    const count = w < 768 ? 95 : 155;
    const particles = [];
    for (let i = 0; i < count; i++) {
      particles.push({
        angle: Math.random() * Math.PI * 2,
        radius: 0.16 + Math.random() * 0.92,
        spinSpeed: 2.6 + Math.random() * 4.4,
        size: 1 + Math.random() * 2.4,
        color: Math.random() > 0.35 ? '#FFFFFF' : Math.random() > 0.5 ? '#BAE6FD' : '#94A3B8',
      });
    }

    const start = performance.now();

    function frame(now) {
      const rawP = Math.min(1, (now - start) / DURATION_MS);
      const p = mode === 'exit' ? 1 - rawP : rawP;
      const easeIn = p * p * (2.2 - 1.2 * p);

      ctx.clearRect(0, 0, w, h);

      // Darken outer void toward pure black #000000
      ctx.fillStyle = `rgba(0, 0, 0, ${Math.min(1, 0.25 + p * 0.85)})`;
      ctx.fillRect(0, 0, w, h);

      // Expanding black hole radius
      const holeR = Math.max(8, (w < 768 ? 22 : 30) + Math.pow(easeIn, 1.55) * (maxR * 0.62));
      const diskRx = holeR * (2.65 - p * 0.35);
      const diskRy = holeR * (0.76 - p * 0.1);

      // Back half of glowing accretion disk (tilted ellipse behind event horizon)
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(-0.28 + rawP * 0.65);

      for (let ring = 0; ring < 3; ring++) {
        const scale = 1 + ring * 0.24;
        const grad = ctx.createRadialGradient(0, 0, holeR * 0.85, 0, 0, diskRx * scale);
        grad.addColorStop(0, `rgba(255, 255, 255, ${0.88 - ring * 0.22})`);
        grad.addColorStop(0.28, `rgba(186, 230, 253, ${0.65 - ring * 0.18})`);
        grad.addColorStop(0.58, `rgba(96, 165, 250, ${0.32 - ring * 0.08})`);
        grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.strokeStyle = grad;
        ctx.lineWidth = (10 - ring * 2.5) * (0.7 + p * 0.7);
        ctx.beginPath();
        ctx.ellipse(0, 0, diskRx * scale, diskRy * scale, 0, Math.PI, Math.PI * 2);
        ctx.stroke();
      }
      ctx.restore();

      // Swirling gravitational star & plasma streaks pulled inward
      ctx.lineCap = 'round';
      for (let i = 0; i < particles.length; i++) {
        const pt = particles[i];
        const pull = Math.max(0.02, pt.radius * (1 - easeIn * 0.94));
        const r = pull * maxR * 0.95 + holeR * 0.65;
        const ang = pt.angle + rawP * pt.spinSpeed * (1.25 - pt.radius * 0.4);
        const x1 = cx + Math.cos(ang) * r;
        const y1 = cy + Math.sin(ang) * r * 0.74;
        const trailAng = ang - 0.12 - easeIn * 0.28;
        const trailR = r * (1.06 + easeIn * 0.18);
        const x2 = cx + Math.cos(trailAng) * trailR;
        const y2 = cy + Math.sin(trailAng) * trailR * 0.74;
        const alpha = Math.min(1, (1 - rawP * 0.35) * (0.45 + p * 0.55));

        ctx.strokeStyle = pt.color;
        ctx.globalAlpha = alpha;
        ctx.lineWidth = pt.size * (0.75 + easeIn * 0.5);
        ctx.beginPath();
        ctx.moveTo(x2, y2);
        ctx.lineTo(x1, y1);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;

      // Gravitational lensing outer halo
      const lens = ctx.createRadialGradient(cx, cy, holeR * 0.9, cx, cy, holeR * 2.15);
      lens.addColorStop(0, `rgba(255, 255, 255, ${0.95 * (1 - p * 0.22)})`);
      lens.addColorStop(0.14, `rgba(186, 230, 253, ${0.72 * (1 - p * 0.28)})`);
      lens.addColorStop(0.42, `rgba(56, 189, 248, ${0.24 * (1 - p * 0.3)})`);
      lens.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = lens;
      ctx.beginPath();
      ctx.arc(cx, cy, holeR * 2.15, 0, Math.PI * 2);
      ctx.fill();

      // Pure black Event Horizon singularity sphere
      ctx.fillStyle = '#000000';
      ctx.beginPath();
      ctx.arc(cx, cy, holeR, 0, Math.PI * 2);
      ctx.fill();

      // Crisp white relativistic photon ring hugging the event horizon
      ctx.strokeStyle = `rgba(255, 255, 255, ${0.92 - p * 0.35})`;
      ctx.lineWidth = 2.2 + easeIn * 1.4;
      ctx.beginPath();
      ctx.arc(cx, cy, holeR + 1, 0, Math.PI * 2);
      ctx.stroke();

      // Front half of spinning accretion disk passing in front of the black hole
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(-0.28 + rawP * 0.65);
      for (let ring = 0; ring < 2; ring++) {
        const scale = 1 + ring * 0.22;
        const grad = ctx.createRadialGradient(0, 0, holeR * 0.85, 0, 0, diskRx * scale);
        grad.addColorStop(0, `rgba(255, 255, 255, ${0.96 - ring * 0.24})`);
        grad.addColorStop(0.32, `rgba(224, 242, 254, ${0.72 - ring * 0.2})`);
        grad.addColorStop(0.68, `rgba(96, 165, 250, ${0.28 - ring * 0.08})`);
        grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.strokeStyle = grad;
        ctx.lineWidth = (7.5 - ring * 2.2) * (0.7 + p * 0.65);
        ctx.beginPath();
        ctx.ellipse(0, 0, diskRx * scale, diskRy * scale, 0, 0, Math.PI);
        ctx.stroke();
      }
      ctx.restore();

      // Final full-black plunge inside the singularity
      if (mode === 'enter' && rawP > 0.72) {
        const fadeOut = (rawP - 0.72) / 0.28;
        ctx.fillStyle = `rgba(0, 0, 0, ${fadeOut})`;
        ctx.fillRect(0, 0, w, h);
      }

      if (rawP < 1) {
        animId = requestAnimationFrame(frame);
      } else {
        animId = null;
        if (mode === 'exit') {
          ov.classList.remove('active');
          active = false;
        }
        if (onComplete) onComplete();
      }
    }

    animId = requestAnimationFrame(frame);
  }

  function resetState() {
    if (animId) {
      cancelAnimationFrame(animId);
      animId = null;
    }
    active = false;
    if (overlay) overlay.classList.remove('active');
    const card = document.querySelector('.tv-auth-card');
    if (card) card.classList.remove('tv-bh-suck');
  }

  // Handle browser Back button (bfcache) cleanly
  window.addEventListener('pageshow', (e) => {
    if (e.persisted) resetState();
  });

  // Reverse emergence when arriving on an auth page from a black hole portal
  try {
    if (sessionStorage.getItem(ENTER_KEY) === '1') {
      sessionStorage.removeItem(ENTER_KEY);
      if (!reducedMotion) {
        const card = document.querySelector('.tv-auth-card');
        if (card) {
          card.classList.add('tv-bh-emerge');
          setTimeout(() => card.classList.remove('tv-bh-emerge'), 650);
        }
      }
    }
  } catch (_) {}

  // Intercept auth forms (Sign in, Create account, Forgot password, Reset password)
  document.querySelectorAll('.tv-auth-card form').forEach((form) => {
    form.addEventListener('submit', (e) => {
      if (reducedMotion || form.dataset.bhBypass === '1') return;
      if (typeof form.checkValidity === 'function' && !form.checkValidity()) return;
      e.preventDefault();
      try {
        sessionStorage.setItem(ENTER_KEY, '1');
      } catch (_) {}
      playBlackHole(() => {
        form.dataset.bhBypass = '1';
        HTMLFormElement.prototype.submit.call(form);
      }, 'enter');
    });
  });

  // Intercept navigation links between auth pages (Create one, Sign in, Forgot password, etc.)
  document.querySelectorAll('.tv-auth-card a[href]').forEach((link) => {
    const href = link.getAttribute('href') || '';
    if (!href.startsWith('/auth/') || href.startsWith('/auth/google')) return;
    link.addEventListener('click', (e) => {
      if (reducedMotion || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
      e.preventDefault();
      try {
        sessionStorage.setItem(ENTER_KEY, '1');
      } catch (_) {}
      playBlackHole(() => {
        window.location.href = link.href;
      }, 'enter');
    });
  });
})();
