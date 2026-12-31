/* ThreatVision 3D Looping Universe, Milky Way, Solar System & Cosmic Blast Background
 * Pure 60fps HTML5 3D-projected Canvas (zero video download lag, crisp at retina DPR).
 * Active in Dark Mode (deep black & dark-blue cosmic theme with white & light-blue energy).
 * Respects prefers-reduced-motion and pauses automatically when tab is hidden.
 */

(function initUniverseBackground() {
  const canvas = document.getElementById('tv-starfield-bg');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const reducedMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let width = 0;
  let height = 0;
  let dpr = 1;
  let animId = null;
  let running = false;
  let isMobile = false;

  const STAR_COLORS = ['#FFFFFF', '#F8FAFC', '#E2E8F0', '#E0F2FE', '#BAE6FD'];
  const GALAXY_COLORS = [
    [255, 255, 255],
    [248, 250, 252],
    [226, 232, 240],
    [224, 242, 254],
    [186, 230, 253],
    [147, 197, 253],
    [148, 163, 184],
  ];

  // 8 Planets with distinct sizes, orbital radii (relative to solarScale), speeds, and colors
  const PLANET_DEFS = [
    { name: 'Mercury', orbit: 0.14, size: 2.3, speed: 1.55, color: '#CBD5E1', glow: '#94A3B8', angle: 0.4 },
    { name: 'Venus', orbit: 0.20, size: 3.6, speed: 1.12, color: '#FDE68A', glow: '#F59E0B', angle: 2.1 },
    { name: 'Earth', orbit: 0.28, size: 4.1, speed: 0.85, color: '#38BDF8', glow: '#60A5FA', angle: 3.7, moon: true },
    { name: 'Mars', orbit: 0.36, size: 3.1, speed: 0.68, color: '#FB923C', glow: '#EA580C', angle: 5.0 },
    { name: 'Jupiter', orbit: 0.52, size: 8.2, speed: 0.40, color: '#FDBA74', glow: '#D97706', angle: 1.2, bands: true },
    { name: 'Saturn', orbit: 0.68, size: 6.6, speed: 0.29, color: '#FEF08A', glow: '#EAB308', angle: 4.4, ring: true },
    { name: 'Uranus', orbit: 0.82, size: 4.4, speed: 0.21, color: '#7DD3FC', glow: '#38BDF8', angle: 2.8, thinRing: true },
    { name: 'Neptune', orbit: 0.95, size: 4.2, speed: 0.16, color: '#60A5FA', glow: '#2563EB', angle: 0.9 },
  ];

  const stars = [];
  const galaxy = [];
  const asteroids = [];
  const shooters = [];
  const blastParticles = [];
  let lightningBolts = [];

  // Blast cycle timeline (seconds)
  const CYCLE_SECONDS = 11.5;
  const CHARGE_START = 5.4;
  const BLAST_TIME = 6.8;
  const BLAST_END = 10.6;
  let simTime = 0;
  let lastTs = 0;
  let lastBlastCycle = -1;

  function rand(min, max) {
    return min + Math.random() * (max - min);
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    isMobile = width < 768;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function makeStar(randomZ = true) {
    return {
      x: rand(-1.05, 1.05),
      y: rand(-1.05, 1.05),
      z: randomZ ? rand(0.08, 1.0) : 1.0,
      speed: rand(0.0005, 0.0022),
      fallSpeed: rand(0.00035, 0.0012),
      size: rand(0.7, 2.2),
      color: STAR_COLORS[Math.floor(Math.random() * STAR_COLORS.length)],
      phase: rand(0, Math.PI * 2),
      twinkleSpeed: rand(0.015, 0.045),
    };
  }

  function seedGalaxy() {
    galaxy.length = 0;
    const count = isMobile ? 280 : 540;
    const arms = 4;
    for (let i = 0; i < count; i++) {
      const arm = i % arms;
      const dist = Math.pow(Math.random(), 1.35); // denser near core
      const baseAngle = (arm / arms) * Math.PI * 2;
      const spin = dist * 4.25;
      const scatter = (rand(-1, 1) + rand(-1, 1)) * 0.5 * (0.14 + dist * 0.42);
      const angle = baseAngle + spin + scatter;
      const thickness = (1 - dist * 0.65) * 0.065;
      const colorIdx =
        dist < 0.16
          ? Math.floor(rand(0, 2))
          : dist < 0.48
          ? Math.floor(rand(1, 5))
          : Math.floor(rand(3, GALAXY_COLORS.length));
      const rgb = GALAXY_COLORS[colorIdx];
      galaxy.push({
        baseRadius: 0.03 + dist * 0.97,
        baseAngle: angle,
        yOffset: rand(-thickness, thickness),
        size: dist < 0.18 ? rand(1.3, 2.8) : rand(0.8, 2.2),
        rgb,
        alpha: rand(0.35, 0.95) * (1 - dist * 0.45),
        twinkle: rand(0, Math.PI * 2),
      });
    }
  }

  function seedAsteroids() {
    asteroids.length = 0;
    const count = isMobile ? 45 : 95;
    for (let i = 0; i < count; i++) {
      asteroids.push({
        orbit: rand(0.41, 0.46),
        angle: rand(0, Math.PI * 2),
        speed: rand(0.46, 0.57),
        yOffset: rand(-0.015, 0.015),
        size: rand(0.65, 1.35),
        alpha: rand(0.28, 0.65),
      });
    }
  }

  function makeShooter(initial = false) {
    const startX = rand(0.05, 1.2) * width;
    const startY = initial ? rand(-0.2, 0.7) * height : rand(-0.25, -0.02) * height;
    const angle = rand(2.15, 2.48);
    const speed = rand(6.2, 11.8);
    return {
      x: startX,
      y: startY,
      vx: Math.cos(angle) * speed,
      vy: Math.sin(angle) * speed,
      length: rand(90, 190),
      width: rand(1.2, 2.4),
      alpha: 0,
      maxAlpha: rand(0.6, 0.95),
      life: 0,
      maxLife: rand(65, 130),
      delay: initial ? rand(0, 150) : rand(30, 180),
      isLightBlue: Math.random() > 0.3,
    };
  }

  function triggerBlastDebris() {
    blastParticles.length = 0;
    const count = isMobile ? 85 : 150;
    for (let i = 0; i < count; i++) {
      const theta = rand(0, Math.PI * 2);
      const phi = Math.acos(rand(-1, 1));
      const speed = rand(0.55, 1.75);
      const rgb = GALAXY_COLORS[Math.floor(rand(0, 5))];
      blastParticles.push({
        dx: Math.sin(phi) * Math.cos(theta),
        dy: Math.cos(phi) * 0.65,
        dz: Math.sin(phi) * Math.sin(theta),
        speed,
        size: rand(1.1, 3.2),
        rgb,
        trail: rand(0.06, 0.14),
        isCore: i < 28,
      });
    }

    // Generate branching white & light-blue cosmic lightning bolts from center
    lightningBolts = [];
    const boltCount = isMobile ? 5 : 8;
    for (let b = 0; b < boltCount; b++) {
      const baseAngle = (b / boltCount) * Math.PI * 2 + rand(-0.25, 0.25);
      const segments = [];
      let r = 0.04;
      let a = baseAngle;
      const steps = 8;
      for (let s = 0; s < steps; s++) {
        const nextR = r + rand(0.09, 0.15);
        const nextA = a + rand(-0.28, 0.28);
        segments.push({ r1: r, a1: a, r2: nextR, a2: nextA });
        // Occasional fork
        if (s > 1 && s < 6 && Math.random() < 0.45) {
          const fa = nextA + (Math.random() < 0.5 ? 1 : -1) * rand(0.35, 0.65);
          segments.push({ r1: nextR, a1: nextA, r2: nextR + rand(0.08, 0.16), a2: fa, fork: true });
        }
        r = nextR;
        a = nextA;
      }
      lightningBolts.push({ segments, color: Math.random() > 0.4 ? '#BAE6FD' : '#FFFFFF' });
    }
  }

  function seedScene() {
    stars.length = 0;
    shooters.length = 0;
    const starCount = isMobile ? 125 : 210;
    for (let i = 0; i < starCount; i++) stars.push(makeStar(true));
    for (let i = 0; i < (isMobile ? 4 : 6); i++) shooters.push(makeShooter(true));
    seedGalaxy();
    seedAsteroids();
  }

  // Project a 3D point around a tilted galactic/solar center
  function project3D(x, y, z, cx, cy, tiltX, rollZ, fov) {
    // Rotate around X axis (tilt disk in perspective)
    const cosX = Math.cos(tiltX);
    const sinX = Math.sin(tiltX);
    const y1 = y * cosX - z * sinX;
    const z1 = y * sinX + z * cosX;

    // Subtle roll around Z axis
    const cosZ = Math.cos(rollZ);
    const sinZ = Math.sin(rollZ);
    const x2 = x * cosZ - y1 * sinZ;
    const y2 = x * sinZ + y1 * cosZ;

    const perspective = fov / Math.max(0.45, fov + z1);
    return {
      sx: cx + x2 * perspective,
      sy: cy + y2 * perspective,
      z: z1,
      p: perspective,
    };
  }

  function drawOrbitalRing(cx, cy, radiusPx, tiltX, rollZ, fov, alpha, highlight = false) {
    const steps = isMobile ? 56 : 84;
    ctx.lineWidth = highlight ? 1.25 : 0.85;

    // Draw back half dimmer, front half slightly brighter for true 3D depth
    for (let half = 0; half < 2; half++) {
      ctx.beginPath();
      const start = half === 0 ? Math.PI : 0;
      const end = half === 0 ? Math.PI * 2 : Math.PI;
      for (let i = 0; i <= steps / 2; i++) {
        const a = start + (i / (steps / 2)) * (end - start);
        const pt = project3D(Math.cos(a) * radiusPx, 0, Math.sin(a) * radiusPx, cx, cy, tiltX, rollZ, fov);
        if (i === 0) ctx.moveTo(pt.sx, pt.sy);
        else ctx.lineTo(pt.sx, pt.sy);
      }
      const mult = half === 0 ? 0.5 : 1.0;
      ctx.strokeStyle = highlight
        ? `rgba(186, 230, 253, ${alpha * mult})`
        : `rgba(96, 165, 250, ${alpha * mult})`;
      ctx.stroke();
    }
  }

  function drawPlanet(p, sx, sy, scale, blastGlow) {
    const r = Math.max(1.5, p.size * scale);

    // Subtle atmospheric glow
    const glowR = r * (2.6 + blastGlow * 0.9);
    const atm = ctx.createRadialGradient(sx, sy, r * 0.3, sx, sy, glowR);
    atm.addColorStop(0, p.glow);
    atm.addColorStop(1, 'rgba(2, 6, 23, 0)');
    ctx.globalAlpha = 0.32 + blastGlow * 0.25;
    ctx.fillStyle = atm;
    ctx.beginPath();
    ctx.arc(sx, sy, glowR, 0, Math.PI * 2);
    ctx.fill();
    ctx.globalAlpha = 1;

    // Saturn / Uranus tilted back ring
    if (p.ring || p.thinRing) {
      ctx.save();
      ctx.translate(sx, sy);
      ctx.rotate(-0.34);
      ctx.strokeStyle = p.ring ? 'rgba(254, 240, 138, 0.55)' : 'rgba(125, 211, 252, 0.35)';
      ctx.lineWidth = p.ring ? Math.max(1.4, r * 0.38) : Math.max(0.8, r * 0.14);
      ctx.beginPath();
      ctx.ellipse(0, 0, r * (p.ring ? 2.25 : 1.85), r * 0.62, 0, Math.PI, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }

    // Lit sphere body (light coming from Sun side approximated top-left/core)
    const body = ctx.createRadialGradient(sx - r * 0.3, sy - r * 0.3, r * 0.1, sx, sy, r);
    body.addColorStop(0, '#FFFFFF');
    body.addColorStop(0.28, p.color);
    body.addColorStop(1, '#0F172A');
    ctx.fillStyle = body;
    ctx.beginPath();
    ctx.arc(sx, sy, r, 0, Math.PI * 2);
    ctx.fill();

    // Subtle Jupiter cloud bands
    if (p.bands && r > 3.5) {
      ctx.save();
      ctx.beginPath();
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
      ctx.clip();
      ctx.fillStyle = 'rgba(180, 83, 9, 0.38)';
      ctx.fillRect(sx - r, sy - r * 0.38, r * 2, r * 0.22);
      ctx.fillStyle = 'rgba(255, 237, 213, 0.34)';
      ctx.fillRect(sx - r, sy + r * 0.08, r * 2, r * 0.18);
      ctx.restore();
    }

    // Saturn / Uranus front ring arc
    if (p.ring || p.thinRing) {
      ctx.save();
      ctx.translate(sx, sy);
      ctx.rotate(-0.34);
      ctx.strokeStyle = p.ring ? 'rgba(254, 249, 195, 0.72)' : 'rgba(186, 230, 253, 0.45)';
      ctx.lineWidth = p.ring ? Math.max(1.4, r * 0.38) : Math.max(0.8, r * 0.14);
      ctx.beginPath();
      ctx.ellipse(0, 0, r * (p.ring ? 2.25 : 1.85), r * 0.62, 0, 0, Math.PI);
      ctx.stroke();
      ctx.restore();
    }

    // Earth's orbiting Moon
    if (p.moon) {
      const mAngle = simTime * 2.9;
      const mx = sx + Math.cos(mAngle) * r * 2.3;
      const my = sy + Math.sin(mAngle) * r * 1.1;
      ctx.fillStyle = '#E2E8F0';
      ctx.beginPath();
      ctx.arc(mx, my, Math.max(1.0, r * 0.3), 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function drawSun(cx, cy, baseRadius, chargeLevel, blastGlow) {
    const pulse = 1 + 0.05 * Math.sin(simTime * 3.1) + chargeLevel * 0.38 + blastGlow * 0.55;
    const sunR = baseRadius * pulse;

    // Wide soft outer corona
    const outerR = sunR * (5.2 + chargeLevel * 2.4 + blastGlow * 4.5);
    const corona = ctx.createRadialGradient(cx, cy, sunR * 0.2, cx, cy, outerR);
    corona.addColorStop(0, `rgba(255, 255, 255, ${0.92 + blastGlow * 0.08})`);
    corona.addColorStop(0.14, `rgba(224, 242, 254, ${0.65 + blastGlow * 0.25})`);
    corona.addColorStop(0.32, `rgba(96, 165, 250, ${0.34 + blastGlow * 0.22})`);
    corona.addColorStop(0.62, `rgba(37, 99, 235, ${0.14 + blastGlow * 0.1})`);
    corona.addColorStop(1, 'rgba(2, 6, 23, 0)');
    ctx.fillStyle = corona;
    ctx.beginPath();
    ctx.arc(cx, cy, outerR, 0, Math.PI * 2);
    ctx.fill();

    // Subtle cross diffraction flare spikes
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(simTime * 0.06);
    const spikeLen = sunR * (3.6 + chargeLevel * 3.2 + blastGlow * 6.5);
    for (let i = 0; i < 4; i++) {
      ctx.rotate(Math.PI * 0.25);
      const sg = ctx.createLinearGradient(-spikeLen, 0, spikeLen, 0);
      sg.addColorStop(0, 'rgba(186, 230, 253, 0)');
      sg.addColorStop(0.5, `rgba(255, 255, 255, ${0.22 + chargeLevel * 0.28 + blastGlow * 0.45})`);
      sg.addColorStop(1, 'rgba(186, 230, 253, 0)');
      ctx.strokeStyle = sg;
      ctx.lineWidth = i % 2 === 0 ? 1.5 + blastGlow * 1.4 : 0.9;
      ctx.beginPath();
      ctx.moveTo(-spikeLen, 0);
      ctx.lineTo(spikeLen, 0);
      ctx.stroke();
    }
    ctx.restore();

    // Crisp inner solar disk
    const disk = ctx.createRadialGradient(cx, cy, 0, cx, cy, sunR);
    disk.addColorStop(0, '#FFFFFF');
    disk.addColorStop(0.55, '#E0F2FE');
    disk.addColorStop(0.88, '#93C5FD');
    disk.addColorStop(1, 'rgba(56, 189, 248, 0.25)');
    ctx.fillStyle = disk;
    ctx.beginPath();
    ctx.arc(cx, cy, sunR, 0, Math.PI * 2);
    ctx.fill();
  }

  function drawFrame(dt) {
    if (!reducedMotion) {
      simTime += dt;
    }

    const cycleIdx = Math.floor(simTime / CYCLE_SECONDS);
    const t = simTime % CYCLE_SECONDS;

    // Compute smooth cosmic blast state
    let chargeLevel = 0;
    let blastProgress = 0;
    let blastActive = false;
    let blastGlow = 0;
    let expansion = 1;

    if (!reducedMotion) {
      if (t >= CHARGE_START && t < BLAST_TIME) {
        chargeLevel = (t - CHARGE_START) / (BLAST_TIME - CHARGE_START);
        chargeLevel = chargeLevel * chargeLevel; // smooth ease-in build-up
        expansion = 1 - chargeLevel * 0.14; // brief inward pull before blast!
      } else if (t >= BLAST_TIME && t <= BLAST_END) {
        if (cycleIdx !== lastBlastCycle) {
          lastBlastCycle = cycleIdx;
          triggerBlastDebris();
        }
        blastActive = true;
        blastProgress = (t - BLAST_TIME) / (BLAST_END - BLAST_TIME);
        blastGlow = Math.pow(1 - blastProgress, 1.9);
        // Fast radial blast expansion, then gentle spring-back reform
        const wave = Math.sin(Math.min(1, blastProgress * 1.15) * Math.PI);
        expansion = 1 + wave * 0.42;
      }
    }

    // Center of Milky Way & Solar System (framed gracefully in upper-right/center)
    const cx = isMobile ? width * 0.5 : width * 0.62;
    const cy = isMobile ? height * 0.44 : height * 0.48;
    const galaxyRadius = Math.min(width, height) * (isMobile ? 0.54 : 0.62);
    const solarRadius = Math.min(width, height) * (isMobile ? 0.34 : 0.39);
    const fov = 760;
    const tiltX = 0.56 + Math.sin(simTime * 0.12) * 0.06;
    const rollZ = -0.34 + Math.cos(simTime * 0.09) * 0.04;
    const galaxySpin = simTime * 0.085;

    // 1. Pure black obsidian Universe background
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, width, height);

    const bg = ctx.createRadialGradient(cx, cy, 0, width * 0.5, height * 0.5, Math.max(width, height) * 0.95);
    bg.addColorStop(0, blastGlow > 0.04 ? `rgba(38, 48, 68, ${0.55 * blastGlow})` : 'rgba(18, 22, 32, 0.55)');
    bg.addColorStop(0.28, 'rgba(8, 10, 16, 0.35)');
    bg.addColorStop(0.62, 'rgba(0, 0, 0, 0)');
    bg.addColorStop(1, '#000000');
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, width, height);

    // Subtle deep-space dust veil around the Milky Way core (keeps void strictly black)
    const neb1 = ctx.createRadialGradient(width * 0.24, height * 0.72, 10, width * 0.24, height * 0.72, width * 0.38);
    neb1.addColorStop(0, 'rgba(148, 163, 184, 0.05)');
    neb1.addColorStop(0.5, 'rgba(51, 65, 85, 0.025)');
    neb1.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = neb1;
    ctx.fillRect(0, 0, width, height);

    const neb2 = ctx.createRadialGradient(cx, cy, 10, cx, cy, galaxyRadius * 1.15);
    neb2.addColorStop(0, `rgba(226, 232, 240, ${0.13 + chargeLevel * 0.14 + blastGlow * 0.28})`);
    neb2.addColorStop(0.38, 'rgba(148, 163, 184, 0.05)');
    neb2.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = neb2;
    ctx.fillRect(0, 0, width, height);

    // 2. Deep 3D Universe twinkling stars
    const halfW = width * 0.5;
    const halfH = height * 0.5;
    for (let i = 0; i < stars.length; i++) {
      const s = stars[i];
      if (!reducedMotion) {
        s.z -= s.speed * (1 + blastGlow * 3.0);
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

      const twinkle = 0.55 + 0.45 * Math.sin(s.phase);
      const depthFade = Math.min(1, (1 - s.z) * 1.4 + 0.18);
      const r = Math.min(3.0, s.size * (0.42 + (1 - s.z) * 1.05));
      ctx.globalAlpha = Math.min(1, depthFade * twinkle + blastGlow * 0.18);
      ctx.fillStyle = s.color;
      ctx.beginPath();
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;

    // 3. 3D Tilted Milky Way Spiral Galaxy
    for (let i = 0; i < galaxy.length; i++) {
      const g = galaxy[i];
      const rad = g.baseRadius * galaxyRadius * expansion;
      const ang = g.baseAngle + galaxySpin + (1 - g.baseRadius) * 0.18;
      const px = Math.cos(ang) * rad;
      const pz = Math.sin(ang) * rad;
      const py = g.yOffset * galaxyRadius * (1 + blastGlow * 0.8);
      const pt = project3D(px, py, pz, cx, cy, tiltX, rollZ, fov);
      if (pt.sx < -20 || pt.sx > width + 20 || pt.sy < -20 || pt.sy > height + 20) continue;

      const twinkle = 0.72 + 0.28 * Math.sin(g.twinkle + simTime * 2.1);
      const alpha = Math.min(1, g.alpha * twinkle * (0.68 + pt.p * 0.35) + blastGlow * 0.22);
      const size = Math.max(0.7, g.size * pt.p * (1 + blastGlow * 0.45));

      ctx.fillStyle = `rgba(${g.rgb[0]}, ${g.rgb[1]}, ${g.rgb[2]}, ${alpha})`;
      ctx.beginPath();
      ctx.arc(pt.sx, pt.sy, size, 0, Math.PI * 2);
      ctx.fill();
    }

    // 4. Solar System orbital rings (perspective-projected)
    for (let i = 0; i < PLANET_DEFS.length; i++) {
      const def = PLANET_DEFS[i];
      drawOrbitalRing(cx, cy, def.orbit * solarRadius * expansion, tiltX, rollZ, fov, 0.18 + blastGlow * 0.22, def.ring);
    }

    // Asteroid belt between Mars & Jupiter
    ctx.fillStyle = 'rgba(186, 230, 253, 0.48)';
    for (let i = 0; i < asteroids.length; i++) {
      const a = asteroids[i];
      const ang = a.angle + simTime * a.speed;
      const r = a.orbit * solarRadius * expansion;
      const pt = project3D(Math.cos(ang) * r, a.yOffset * solarRadius, Math.sin(ang) * r, cx, cy, tiltX, rollZ, fov);
      ctx.globalAlpha = a.alpha * (0.7 + pt.p * 0.3);
      ctx.beginPath();
      ctx.arc(pt.sx, pt.sy, a.size * pt.p, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;

    // 5. Depth-sorted Solar System (planets behind Sun -> Sun -> planets in front of Sun)
    const renderItems = PLANET_DEFS.map((def) => {
      const ang = def.angle + simTime * def.speed;
      const r = def.orbit * solarRadius * expansion;
      const pt = project3D(Math.cos(ang) * r, 0, Math.sin(ang) * r, cx, cy, tiltX, rollZ, fov);
      return { def, pt };
    });
    renderItems.sort((a, b) => b.pt.z - a.pt.z);

    let sunDrawn = false;
    const sunBaseRadius = isMobile ? 14 : 20;
    for (let i = 0; i < renderItems.length; i++) {
      const item = renderItems[i];
      if (!sunDrawn && item.pt.z < 0) {
        drawSun(cx, cy, sunBaseRadius, chargeLevel, blastGlow);
        sunDrawn = true;
      }
      drawPlanet(item.def, item.pt.sx, item.pt.sy, item.pt.p, blastGlow);
    }
    if (!sunDrawn) {
      drawSun(cx, cy, sunBaseRadius, chargeLevel, blastGlow);
    }

    // 6. Cosmic Blast Shockwaves, Debris & Lightning Bolts!
    if (blastActive) {
      const eased = 1 - Math.pow(1 - blastProgress, 2.4);
      const maxShockR = Math.max(width, height) * 0.72;

      // Full-screen brief white-silver supernova flash against pure black
      if (blastProgress < 0.28) {
        const flashA = Math.pow(1 - blastProgress / 0.28, 2) * 0.38;
        const flash = ctx.createRadialGradient(cx, cy, 0, cx, cy, maxShockR * 0.9);
        flash.addColorStop(0, `rgba(255, 255, 255, ${flashA})`);
        flash.addColorStop(0.28, `rgba(226, 232, 240, ${flashA * 0.72})`);
        flash.addColorStop(0.62, `rgba(148, 163, 184, ${flashA * 0.22})`);
        flash.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = flash;
        ctx.fillRect(0, 0, width, height);
      }

      // Twin 3D tilted expanding shockwave rings
      drawOrbitalRing(cx, cy, maxShockR * eased, tiltX, rollZ, fov, (1 - blastProgress) * 0.85, true);
      if (blastProgress > 0.08) {
        const p2 = (blastProgress - 0.08) / 0.92;
        const e2 = 1 - Math.pow(1 - p2, 2.1);
        drawOrbitalRing(cx, cy, maxShockR * 0.82 * e2, tiltX + 0.42, rollZ - 0.3, fov, (1 - p2) * 0.55, true);
      }

      // High-velocity 3D supernova debris & plasma streaks
      for (let i = 0; i < blastParticles.length; i++) {
        const bp = blastParticles[i];
        const dist = eased * maxShockR * bp.speed * 0.72;
        const prevDist = Math.max(0, dist - maxShockR * bp.trail * (1 - blastProgress * 0.7));
        const head = project3D(bp.dx * dist, bp.dy * dist, bp.dz * dist, cx, cy, tiltX, rollZ, fov);
        const tail = project3D(bp.dx * prevDist, bp.dy * prevDist, bp.dz * prevDist, cx, cy, tiltX, rollZ, fov);
        const fade = Math.pow(1 - blastProgress, bp.isCore ? 1.2 : 1.55);

        ctx.strokeStyle = `rgba(${bp.rgb[0]}, ${bp.rgb[1]}, ${bp.rgb[2]}, ${fade * 0.85})`;
        ctx.lineWidth = Math.max(0.8, bp.size * head.p * (bp.isCore ? 1.2 : 0.85));
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(tail.sx, tail.sy);
        ctx.lineTo(head.sx, head.sy);
        ctx.stroke();

        ctx.fillStyle = `rgba(255, 255, 255, ${fade * 0.92})`;
        ctx.beginPath();
        ctx.arc(head.sx, head.sy, Math.max(0.9, bp.size * head.p * 0.65), 0, Math.PI * 2);
        ctx.fill();
      }

      // Branching white & light-blue cosmic lightning bolts during blast peak
      if (blastProgress < 0.52) {
        const boltAlpha = Math.pow(1 - blastProgress / 0.52, 1.35) * (0.65 + 0.35 * Math.sin(simTime * 55));
        ctx.lineCap = 'round';
        for (let b = 0; b < lightningBolts.length; b++) {
          const bolt = lightningBolts[b];
          ctx.strokeStyle = bolt.color;
          ctx.globalAlpha = boltAlpha;
          for (let s = 0; s < bolt.segments.length; s++) {
            const seg = bolt.segments[s];
            const scaleR = maxShockR * (0.35 + eased * 0.55);
            const x1 = cx + Math.cos(seg.a1) * seg.r1 * scaleR;
            const y1 = cy + Math.sin(seg.a1) * seg.r1 * scaleR * 0.72;
            const x2 = cx + Math.cos(seg.a2) * seg.r2 * scaleR;
            const y2 = cy + Math.sin(seg.a2) * seg.r2 * scaleR * 0.72;
            ctx.lineWidth = seg.fork ? 1.0 : 2.1;
            ctx.beginPath();
            ctx.moveTo(x1, y1);
            ctx.lineTo(x2, y2);
            ctx.stroke();
          }
        }
        ctx.globalAlpha = 1;
      }
    }

    // 7. Continuous diagonal white & light-blue falling lightning shooting stars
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
        sh.alpha =
          progress < 0.18
            ? (progress / 0.18) * sh.maxAlpha
            : progress > 0.72
            ? ((1 - progress) / 0.28) * sh.maxAlpha
            : sh.maxAlpha;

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
          grad.addColorStop(0.22, `rgba(186, 230, 253, ${sh.alpha * 0.85})`);
          grad.addColorStop(1, 'rgba(37, 99, 235, 0)');
        } else {
          grad.addColorStop(0, `rgba(255, 255, 255, ${sh.alpha})`);
          grad.addColorStop(0.4, `rgba(224, 242, 254, ${sh.alpha * 0.6})`);
          grad.addColorStop(1, 'rgba(147, 197, 253, 0)');
        }
        ctx.strokeStyle = grad;
        ctx.lineWidth = sh.width;
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(sh.x, sh.y);
        ctx.lineTo(tailX, tailY);
        ctx.stroke();
      }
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
      drawFrame(0);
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
    }
  }

  resize();
  seedScene();
  syncState();

  window.addEventListener('resize', () => {
    const wasMobile = isMobile;
    resize();
    if (wasMobile !== isMobile) seedScene();
    if (isDarkActive()) drawFrame(0);
  });
  window.addEventListener('tv:theme_change', syncState);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && isDarkActive()) {
      lastTs = 0;
      drawFrame(0);
    }
  });
})();
