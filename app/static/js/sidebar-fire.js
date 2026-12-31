/* ThreatVision Sidebar 3D Falling Fire Stars & Blast Animation
 * Renders depth-projected fiery falling stars, glowing embers, and periodic
 * 3D fire shockwave explosions inside #tv-sidebar behind nav links.
 * Respects prefers-reduced-motion and pauses when tab is hidden.
 */

(function initSidebarFireAnimation() {
  const sidebar = document.getElementById('tv-sidebar');
  const canvas = document.getElementById('tv-sidebar-fire');
  if (!sidebar || !canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const reducedMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let width = 260;
  let height = 800;
  let dpr = 1;
  let animId = null;
  let running = false;
  let lastTs = 0;

  const EMBER_COLORS = ['#FFFBEB', '#FEF08A', '#FBBF24', '#FB923C', '#EA580C', '#EF4444'];
  const embers = [];
  const fireStars = [];
  const blasts = [];

  let blastTimer = 1.1; // trigger first visible blast soon after load

  function rand(min, max) {
    return min + Math.random() * (max - min);
  }

  function resize() {
    const rect = sidebar.getBoundingClientRect();
    width = Math.max(180, Math.round(rect.width || 260));
    height = Math.max(320, Math.round(rect.height || window.innerHeight));
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function makeEmber(randomY = true) {
    return {
      x: rand(0, width),
      y: randomY ? rand(0, height) : rand(-12, height * 0.2),
      z: rand(0.25, 1.0),
      vx: rand(-10, 10),
      vy: rand(14, 42),
      size: rand(0.9, 2.5),
      color: EMBER_COLORS[Math.floor(Math.random() * EMBER_COLORS.length)],
      phase: rand(0, Math.PI * 2),
      twinkle: rand(2.2, 5.5),
    };
  }

  function makeFireStar(initial = false) {
    const willBlast = Math.random() < 0.48;
    const z = rand(0.45, 1.0); // depth scale
    const speed = rand(140, 260) * z;
    const angle = rand(1.18, 1.42); // steeply falling slightly left-to-right or vice versa
    const dir = Math.random() < 0.5 ? 1 : -1;
    const vx = Math.cos(angle) * speed * dir * 0.65;
    const vy = Math.sin(angle) * speed;
    return {
      x: rand(width * 0.1, width * 0.9),
      y: initial ? rand(-40, height * 0.75) : rand(-120, -25),
      z,
      vx,
      vy,
      length: rand(44, 88) * z,
      radius: rand(2.6, 4.8) * z,
      willBlast,
      blastY: rand(height * 0.22, height * 0.88),
      delay: initial ? rand(0, 1.8) : rand(0.2, 1.6),
      life: 0,
    };
  }

  function spawnBlast(x, y, scale = 1) {
    const count = 30;
    const sparks = [];
    for (let i = 0; i < count; i++) {
      const theta = rand(0, Math.PI * 2);
      const phi = Math.acos(rand(-1, 1));
      const speed = rand(45, 165) * scale;
      sparks.push({
        x,
        y,
        vx: Math.sin(phi) * Math.cos(theta) * speed,
        vy: Math.sin(phi) * Math.sin(theta) * speed - rand(10, 45),
        z: 0.55 + Math.abs(Math.cos(phi)) * 0.55,
        size: rand(1.3, 3.2) * scale,
        color: EMBER_COLORS[Math.floor(Math.random() * EMBER_COLORS.length)],
        trail: rand(0.04, 0.085),
      });
    }
    blasts.push({
      x,
      y,
      scale,
      age: 0,
      duration: rand(1.05, 1.45),
      maxRing: rand(56, 92) * scale,
      tilt: rand(0.32, 0.58),
      rot: rand(-0.45, 0.45),
      sparks,
    });
  }

  function seed() {
    embers.length = 0;
    fireStars.length = 0;
    for (let i = 0; i < 42; i++) embers.push(makeEmber(true));
    for (let i = 0; i < 5; i++) fireStars.push(makeFireStar(true));
  }

  function drawFrame(dt) {
    ctx.clearRect(0, 0, width, height);

    // Subtle deep obsidian & warm magma-glow ambient base
    const baseGrad = ctx.createRadialGradient(
      width * 0.5,
      height * 0.88,
      10,
      width * 0.5,
      height * 0.5,
      height * 0.85
    );
    baseGrad.addColorStop(0, 'rgba(180, 62, 12, 0.16)');
    baseGrad.addColorStop(0.42, 'rgba(124, 45, 18, 0.07)');
    baseGrad.addColorStop(1, 'rgba(4, 6, 12, 0.12)');
    ctx.fillStyle = baseGrad;
    ctx.fillRect(0, 0, width, height);

    // 1. 3D depth-projected falling glowing fire embers
    for (let i = 0; i < embers.length; i++) {
      const e = embers[i];
      if (!reducedMotion) {
        e.x += e.vx * e.z * dt;
        e.y += e.vy * e.z * dt;
        e.phase += e.twinkle * dt;
        if (e.y > height + 16 || e.x < -16 || e.x > width + 16) {
          embers[i] = makeEmber(false);
          continue;
        }
      }
      const alpha = (0.28 + 0.45 * (0.5 + 0.5 * Math.sin(e.phase))) * e.z;
      const r = e.size * (0.6 + e.z * 0.65);

      ctx.globalAlpha = alpha * 0.45;
      const halo = ctx.createRadialGradient(e.x, e.y, 0, e.x, e.y, r * 3.4);
      halo.addColorStop(0, e.color);
      halo.addColorStop(1, 'rgba(234, 88, 12, 0)');
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(e.x, e.y, r * 3.4, 0, Math.PI * 2);
      ctx.fill();

      ctx.globalAlpha = alpha;
      ctx.fillStyle = e.color;
      ctx.beginPath();
      ctx.arc(e.x, e.y, r, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;

    // 2. 3D Falling Fire Stars (fiery meteors with white-hot heads & blazing tails)
    if (!reducedMotion) {
      blastTimer -= dt;
      if (blastTimer <= 0 && blasts.length < 3) {
        spawnBlast(rand(width * 0.2, width * 0.8), rand(height * 0.18, height * 0.82), rand(0.75, 1.15));
        blastTimer = rand(2.2, 3.6);
      }

      for (let i = 0; i < fireStars.length; i++) {
        const fs = fireStars[i];
        if (fs.delay > 0) {
          fs.delay -= dt;
          continue;
        }
        fs.x += fs.vx * dt;
        fs.y += fs.vy * dt;
        fs.life += dt;

        // Check if fire star detonates into a 3D blast
        if (fs.willBlast && fs.y >= fs.blastY) {
          spawnBlast(fs.x, fs.y, 0.8 + fs.z * 0.45);
          fireStars[i] = makeFireStar(false);
          continue;
        }
        if (fs.y > height + 90 || fs.x < -80 || fs.x > width + 80) {
          fireStars[i] = makeFireStar(false);
          continue;
        }

        const mag = Math.hypot(fs.vx, fs.vy) || 1;
        const tailX = fs.x - (fs.vx / mag) * fs.length;
        const tailY = fs.y - (fs.vy / mag) * fs.length;

        // Outer glowing flame trail
        const trail = ctx.createLinearGradient(fs.x, fs.y, tailX, tailY);
        trail.addColorStop(0, 'rgba(255, 251, 235, 0.96)');
        trail.addColorStop(0.18, 'rgba(253, 224, 71, 0.85)');
        trail.addColorStop(0.45, 'rgba(249, 115, 22, 0.58)');
        trail.addColorStop(0.8, 'rgba(220, 38, 38, 0.24)');
        trail.addColorStop(1, 'rgba(220, 38, 38, 0)');

        ctx.strokeStyle = trail;
        ctx.lineWidth = fs.radius * 1.45;
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(fs.x, fs.y);
        ctx.lineTo(tailX, tailY);
        ctx.stroke();

        // Inner hot core streak
        ctx.strokeStyle = 'rgba(255, 255, 255, 0.85)';
        ctx.lineWidth = Math.max(1.0, fs.radius * 0.45);
        ctx.beginPath();
        ctx.moveTo(fs.x, fs.y);
        ctx.lineTo(fs.x - (fs.vx / mag) * fs.length * 0.35, fs.y - (fs.vy / mag) * fs.length * 0.35);
        ctx.stroke();

        // Fiery fireball head glow
        const headR = fs.radius * 3.8;
        const head = ctx.createRadialGradient(fs.x, fs.y, 0, fs.x, fs.y, headR);
        head.addColorStop(0, 'rgba(255, 255, 255, 0.98)');
        head.addColorStop(0.28, 'rgba(254, 240, 138, 0.82)');
        head.addColorStop(0.6, 'rgba(249, 115, 22, 0.4)');
        head.addColorStop(1, 'rgba(220, 38, 38, 0)');
        ctx.fillStyle = head;
        ctx.beginPath();
        ctx.arc(fs.x, fs.y, headR, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    // 3. 3D Fire Star Blast / Explosion Models (shockwave rings + flying 3D sparks)
    for (let i = blasts.length - 1; i >= 0; i--) {
      const b = blasts[i];
      b.age += dt;
      const p = b.age / b.duration;
      if (p >= 1) {
        blasts.splice(i, 1);
        continue;
      }

      const easeOut = 1 - Math.pow(1 - p, 2.5);
      const fade = Math.pow(1 - p, 1.35);

      // Core fireball burst glow
      const coreR = b.maxRing * (0.28 + easeOut * 0.78);
      const core = ctx.createRadialGradient(b.x, b.y, 0, b.x, b.y, coreR);
      core.addColorStop(0, `rgba(255, 255, 255, ${fade * 0.75})`);
      core.addColorStop(0.22, `rgba(253, 224, 71, ${fade * 0.55})`);
      core.addColorStop(0.55, `rgba(234, 88, 12, ${fade * 0.28})`);
      core.addColorStop(1, 'rgba(185, 28, 28, 0)');
      ctx.fillStyle = core;
      ctx.beginPath();
      ctx.arc(b.x, b.y, coreR, 0, Math.PI * 2);
      ctx.fill();

      // Tilted 3D fiery shockwave ring
      ctx.save();
      ctx.translate(b.x, b.y);
      ctx.rotate(b.rot);
      const ringRx = b.maxRing * easeOut;
      const ringRy = ringRx * b.tilt;
      ctx.strokeStyle = `rgba(253, 186, 116, ${fade * 0.85})`;
      ctx.lineWidth = Math.max(1.0, (1 - p) * 3.8);
      ctx.beginPath();
      ctx.ellipse(0, 0, ringRx, ringRy, 0, 0, Math.PI * 2);
      ctx.stroke();

      // Secondary inner plasma ring
      if (p > 0.08) {
        const p2 = (p - 0.08) / 0.92;
        const e2 = 1 - Math.pow(1 - p2, 2.2);
        ctx.strokeStyle = `rgba(255, 251, 235, ${(1 - p2) * 0.65})`;
        ctx.lineWidth = Math.max(0.8, (1 - p2) * 2.2);
        ctx.beginPath();
        ctx.ellipse(0, 0, ringRx * 0.72 * e2 / Math.max(0.1, easeOut), ringRy * 0.72 * e2 / Math.max(0.1, easeOut), 0, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.restore();

      // Exploding 3D spark streaks with gravity drag
      ctx.lineCap = 'round';
      for (let s = 0; s < b.sparks.length; s++) {
        const sp = b.sparks[s];
        const prevX = sp.x;
        const prevY = sp.y;
        sp.vx *= 0.965;
        sp.vy = sp.vy * 0.965 + 78 * dt; // subtle gravity pull
        sp.x += sp.vx * dt;
        sp.y += sp.vy * dt;

        ctx.globalAlpha = fade * 0.92;
        ctx.strokeStyle = sp.color;
        ctx.lineWidth = sp.size * sp.z * (1 - p * 0.45);
        ctx.beginPath();
        ctx.moveTo(prevX - sp.vx * sp.trail * 0.35, prevY - sp.vy * sp.trail * 0.35);
        ctx.lineTo(sp.x, sp.y);
        ctx.stroke();

        ctx.fillStyle = '#FFFBEB';
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, Math.max(0.8, sp.size * sp.z * 0.52 * (1 - p * 0.3)), 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }
  }

  function isDarkActive() {
    return document.documentElement.getAttribute('data-theme') === 'dark';
  }

  function loop(ts) {
    if (!running) return;
    if (!lastTs) lastTs = ts;
    const dt = Math.min(0.05, Math.max(0.001, (ts - lastTs) / 1000));
    lastTs = ts;
    if (!document.hidden && isDarkActive()) {
      drawFrame(dt);
    }
    animId = requestAnimationFrame(loop);
  }

  function syncState() {
    const dark = isDarkActive();
    canvas.classList.toggle('active', dark);
    if (dark) {
      drawFrame(0.016);
      if (!running && !reducedMotion) {
        lastTs = 0;
        running = true;
        animId = requestAnimationFrame(loop);
      }
    } else {
      running = false;
      if (animId) {
        cancelAnimationFrame(animId);
        animId = null;
      }
      ctx.clearRect(0, 0, width, height);
    }
  }

  resize();
  seed();
  syncState();

  window.addEventListener('tv:theme_change', syncState);

  if (typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(() => {
      resize();
      if (isDarkActive() && reducedMotion) drawFrame(0);
    }).observe(sidebar);
  } else {
    window.addEventListener('resize', resize);
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) lastTs = 0;
  });

  // Safety cleanup if ever unloaded
  window.addEventListener('pagehide', () => {
    running = false;
    if (animId) cancelAnimationFrame(animId);
  });
})();
