/* ThreatVision 3D Looping Falling Stars & Light-Blue Lightning Starfield Background
 * Pure 60fps HTML5 3D-projected Canvas (zero video download lag, crisp at retina DPR).
 * Active in Dark Mode (black & dark-blue cosmic theme with white & light-blue glowing stars).
 * Respects prefers-reduced-motion and pauses automatically when tab is hidden.
 */

(function initStarfieldBackground() {
  const canvas = document.getElementById('tv-starfield-bg');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let width = 0;
  let height = 0;
  let dpr = 1;
  let animId = null;
  let running = false;

  const STAR_COUNT = 220;
  const SHOOTER_COUNT = 7;
  const stars = [];
  const shooters = [];

  const STAR_COLORS = ['#FFFFFF', '#E0F2FE', '#BAE6FD', '#93C5FD', '#60A5FA'];

  function rand(min, max) {
    return min + Math.random() * (max - min);
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function makeStar(randomZ = true) {
    return {
      x: rand(-1, 1),
      y: rand(-1, 1),
      z: randomZ ? rand(0.08, 1.0) : 1.0,
      speed: rand(0.0008, 0.0032),
      fallSpeed: rand(0.0005, 0.0018),
      size: rand(0.9, 2.5),
      color: STAR_COLORS[Math.floor(Math.random() * STAR_COLORS.length)],
      phase: rand(0, Math.PI * 2),
      twinkleSpeed: rand(0.015, 0.045),
    };
  }

  function makeShooter(initial = false) {
    const startX = rand(0.05, 1.2) * width;
    const startY = initial ? rand(-0.2, 0.7) * height : rand(-0.25, -0.02) * height;
    const angle = rand(2.15, 2.48); // diagonal falling down-left lightning streak
    const speed = rand(6.5, 12.5);
    return {
      x: startX,
      y: startY,
      vx: Math.cos(angle) * speed,
      vy: Math.sin(angle) * speed,
      length: rand(95, 210),
      width: rand(1.4, 2.6),
      alpha: 0,
      maxAlpha: rand(0.7, 1.0),
      life: 0,
      maxLife: rand(65, 130),
      delay: initial ? rand(0, 140) : rand(25, 160),
      isLightBlue: Math.random() > 0.35,
    };
  }

  function seedScene() {
    stars.length = 0;
    shooters.length = 0;
    for (let i = 0; i < STAR_COUNT; i++) stars.push(makeStar(true));
    for (let i = 0; i < SHOOTER_COUNT; i++) shooters.push(makeShooter(true));
  }

  let flashAlpha = 0;
  let frameCount = 0;

  function drawFrame() {
    frameCount += 1;

    // Deep black & dark-blue cosmic background gradient
    const bg = ctx.createRadialGradient(
      width * 0.72,
      height * 0.14,
      0,
      width * 0.5,
      height * 0.5,
      Math.max(width, height) * 0.95
    );
    bg.addColorStop(0, '#0B2352');
    bg.addColorStop(0.38, '#05122B');
    bg.addColorStop(0.75, '#030916');
    bg.addColorStop(1, '#01030A');
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, width, height);

    // Occasional soft light-blue atmospheric lightning shimmer
    if (!reducedMotion && Math.random() < 0.0022 && flashAlpha <= 0.01) {
      flashAlpha = rand(0.08, 0.16);
    }
    if (flashAlpha > 0.002) {
      const boltX = width * rand(0.25, 0.85);
      const lg = ctx.createRadialGradient(boltX, height * 0.12, 10, boltX, height * 0.25, width * 0.45);
      lg.addColorStop(0, `rgba(186, 230, 253, ${flashAlpha})`);
      lg.addColorStop(0.5, `rgba(56, 189, 248, ${flashAlpha * 0.45})`);
      lg.addColorStop(1, 'rgba(2, 6, 23, 0)');
      ctx.fillStyle = lg;
      ctx.fillRect(0, 0, width, height);
      flashAlpha *= 0.88;
    }

    // 3D depth-projected falling & twinkling stars
    const halfW = width * 0.5;
    const halfH = height * 0.5;
    for (let i = 0; i < stars.length; i++) {
      const s = stars[i];
      if (!reducedMotion) {
        s.z -= s.speed;
        s.y += s.fallSpeed;
        s.phase += s.twinkleSpeed;
        if (s.z <= 0.06 || s.y > 1.15) {
          stars[i] = makeStar(false);
          continue;
        }
      }

      const scale = 1 / s.z;
      const sx = halfW + s.x * halfW * scale * 0.65;
      const sy = halfH + s.y * halfH * scale * 0.65;
      if (sx < -10 || sx > width + 10 || sy < -10 || sy > height + 10) continue;

      const twinkle = 0.58 + 0.42 * Math.sin(s.phase);
      const depthFade = Math.min(1, (1 - s.z) * 1.45 + 0.2);
      const radius = Math.min(3.4, s.size * (0.45 + (1 - s.z) * 1.15));

      ctx.globalAlpha = depthFade * twinkle;
      // Soft outer halo for closer bright stars
      if (radius > 1.45) {
        const halo = ctx.createRadialGradient(sx, sy, 0, sx, sy, radius * 4.2);
        halo.addColorStop(0, s.color);
        halo.addColorStop(1, 'rgba(96, 165, 250, 0)');
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(sx, sy, radius * 4.2, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = s.color;
      ctx.beginPath();
      ctx.arc(sx, sy, radius, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;

    // Falling white & light-blue lightning shooting stars
    if (!reducedMotion) {
      for (let i = 0; i < shooters.length; i++) {
        const sh = shooters[i];
        if (sh.delay > 0) {
          sh.delay -= 1;
          continue;
        }
        sh.x += sh.vx;
        sh.y += sh.vy;
        sh.life += 1;

        const progress = sh.life / sh.maxLife;
        if (progress < 0.18) {
          sh.alpha = (progress / 0.18) * sh.maxAlpha;
        } else if (progress > 0.72) {
          sh.alpha = ((1 - progress) / 0.28) * sh.maxAlpha;
        } else {
          sh.alpha = sh.maxAlpha;
        }

        if (sh.life >= sh.maxLife || sh.x < -250 || sh.y > height + 250) {
          shooters[i] = makeShooter(false);
          continue;
        }

        const mag = Math.hypot(sh.vx, sh.vy) || 1;
        const tailX = sh.x - (sh.vx / mag) * sh.length;
        const tailY = sh.y - (sh.vy / mag) * sh.length;

        const grad = ctx.createLinearGradient(sh.x, sh.y, tailX, tailY);
        if (sh.isLightBlue) {
          grad.addColorStop(0, `rgba(255, 255, 255, ${sh.alpha})`);
          grad.addColorStop(0.18, `rgba(186, 230, 253, ${sh.alpha * 0.9})`);
          grad.addColorStop(0.55, `rgba(96, 165, 250, ${sh.alpha * 0.45})`);
          grad.addColorStop(1, 'rgba(37, 99, 235, 0)');
        } else {
          grad.addColorStop(0, `rgba(255, 255, 255, ${sh.alpha})`);
          grad.addColorStop(0.35, `rgba(224, 242, 254, ${sh.alpha * 0.65})`);
          grad.addColorStop(1, 'rgba(147, 197, 253, 0)');
        }

        // Glow streak
        ctx.strokeStyle = grad;
        ctx.lineWidth = sh.width;
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(sh.x, sh.y);
        ctx.lineTo(tailX, tailY);
        ctx.stroke();

        // Bright lightning head flare
        const head = ctx.createRadialGradient(sh.x, sh.y, 0, sh.x, sh.y, 12);
        head.addColorStop(0, `rgba(255, 255, 255, ${sh.alpha})`);
        head.addColorStop(0.4, `rgba(125, 211, 252, ${sh.alpha * 0.7})`);
        head.addColorStop(1, 'rgba(56, 189, 248, 0)');
        ctx.fillStyle = head;
        ctx.beginPath();
        ctx.arc(sh.x, sh.y, 12, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    void frameCount;
  }

  function isDarkActive() {
    return document.documentElement.getAttribute('data-theme') === 'dark';
  }

  function loop() {
    if (!running) return;
    if (!document.hidden && isDarkActive()) {
      drawFrame();
    }
    animId = requestAnimationFrame(loop);
  }

  function syncState() {
    const dark = isDarkActive();
    canvas.classList.toggle('active', dark);
    if (dark) {
      drawFrame();
      if (!running && !reducedMotion) {
        running = true;
        loop();
      }
    } else {
      running = false;
      if (animId) {
        cancelAnimationFrame(animId);
        animId = null;
      }
    }
  }

  resize();
  seedScene();
  syncState();

  window.addEventListener('resize', () => {
    resize();
    if (isDarkActive()) drawFrame();
  });
  window.addEventListener('tv:theme_change', syncState);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && isDarkActive()) drawFrame();
  });
})();
