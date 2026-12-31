/* Shared ThreatVision World Map & 3D Globe renderer using local Natural Earth all-countries geometry.
 * 100% CSP-safe & offline-safe: loads /static/data/world-countries.json (served from 'self').
 * Markers appear ONLY for records explicitly carrying a country code (never fabricated locations).
 */

const SEV_COLORS = {
  critical: '#DC2626',
  high: '#EA580C',
  medium: '#CA8A04',
  low: '#16A34A',
  info: '#60A5FA',
};

const SEV_HEX = {
  critical: 0xdc2626,
  high: 0xea580c,
  medium: 0xca8a04,
  low: 0x16a34a,
  info: 0x60a5fa,
};

let worldDataPromise = null;

export function loadWorldCountries() {
  if (!worldDataPromise) {
    worldDataPromise = fetch('/static/data/world-countries.json', { credentials: 'same-origin' })
      .then((res) => {
        if (!res.ok) throw new Error('World map geometry failed to load.');
        return res.json();
      })
      .catch((err) => {
        worldDataPromise = null;
        throw err;
      });
  }
  return worldDataPromise;
}

function normalizeName(name) {
  return String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function buildCountryLookup(activeCountries) {
  const byName = new Map();
  const alias = {
    'united states': ['united states of america', 'usa'],
    'russia': ['russian federation'],
    'south korea': ['korea', 'republic of korea', 's korea'],
    'united kingdom': ['uk', 'great britain'],
    'united arab emirates': ['uae'],
  };
  (activeCountries || []).forEach((c) => {
    const k = normalizeName(c.country_name);
    byName.set(k, c);
    (alias[k] || []).forEach((a) => byName.set(a, c));
  });
  return byName;
}

function drawEquirectangularCanvas(worldData, activeCountries, { width = 2048, height = 1024, dark = true } = {}) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');

  // Ocean background gradient
  const bg = ctx.createLinearGradient(0, 0, 0, height);
  if (dark) {
    bg.addColorStop(0, '#091529');
    bg.addColorStop(0.5, '#0D213F');
    bg.addColorStop(1, '#091529');
  } else {
    bg.addColorStop(0, '#DCE8F7');
    bg.addColorStop(0.5, '#EBF3FC');
    bg.addColorStop(1, '#DCE8F7');
  }
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, width, height);

  // Subtle lat/lon graticule
  ctx.strokeStyle = dark ? 'rgba(96, 165, 250, 0.12)' : 'rgba(22, 78, 155, 0.12)';
  ctx.lineWidth = Math.max(0.8, width / 1800);
  for (let lon = -150; lon <= 150; lon += 30) {
    const x = ((lon + 180) / 360) * width;
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    const y = ((90 - lat) / 180) * height;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const lookup = buildCountryLookup(activeCountries);
  const projectX = (lon) => ((lon + 180) / 360) * width;
  const projectY = (lat) => ((90 - lat) / 180) * height;

  const baseFill = dark ? '#18345E' : '#FFFFFF';
  const baseStroke = dark ? 'rgba(125, 185, 255, 0.45)' : 'rgba(100, 116, 139, 0.55)';
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';

  const countries = worldData.countries || [];
  countries.forEach((country) => {
    const match = lookup.get(normalizeName(country.name));
    if (match) {
      const hex = SEV_COLORS[match.max_severity] || SEV_COLORS.info;
      ctx.fillStyle = dark ? `${hex}55` : `${hex}38`;
      ctx.strokeStyle = hex;
      ctx.lineWidth = Math.max(1.4, width / 900);
    } else {
      ctx.fillStyle = baseFill;
      ctx.strokeStyle = baseStroke;
      ctx.lineWidth = Math.max(0.8, width / 1450);
    }

    (country.polygons || []).forEach((ring) => {
      if (!ring || ring.length < 3) return;
      ctx.beginPath();
      for (let i = 0; i < ring.length; i++) {
        const [lon, lat] = ring[i];
        const x = projectX(lon);
        const y = projectY(lat);
        if (i === 0) {
          ctx.moveTo(x, y);
        } else {
          // Guard antimeridian jumps (+/-180)
          const prevLon = ring[i - 1][0];
          if (Math.abs(lon - prevLon) > 180) {
            ctx.moveTo(x, y);
          } else {
            ctx.lineTo(x, y);
          }
        }
      }
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    });
  });

  return canvas;
}

function ensureTooltip(container) {
  let tip = container.querySelector('.tv-map-tooltip');
  if (!tip) {
    tip = document.createElement('div');
    tip.className = 'tv-map-tooltip';
    tip.hidden = true;
    container.appendChild(tip);
  }
  return tip;
}

/**
 * Render an interactive flat equirectangular world map showing ALL countries with borders.
 */
export async function renderFlatWorldMap(container, activeCountries = [], { onCountryClick = null, showLegend = false } = {}) {
  if (!container) return;
  const worldData = await loadWorldCountries();
  const isDarkTheme = document.documentElement.getAttribute('data-theme') === 'dark';

  // Preserve overlay elements if present
  container.querySelectorAll('canvas, .tv-map-tooltip, .tv-map-legend').forEach((n) => n.remove());

  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.max(container.clientWidth || 400, 280);
  const h = Math.max(container.clientHeight || 220, 180);

  const canvas = document.createElement('canvas');
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  canvas.style.width = '100%';
  canvas.style.height = '100%';
  canvas.style.display = 'block';
  container.appendChild(canvas);

  // Render crisp world map polygons directly at display resolution
  const mapCanvas = drawEquirectangularCanvas(worldData, activeCountries, {
    width: Math.max(1200, Math.round(w * dpr * 1.5)),
    height: Math.max(600, Math.round(h * dpr * 1.5)),
    dark: true, // Always rich SOC blue/navy ocean so markers pop clearly in light & dark themes
  });

  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);

  // Crop polar Antarctica strip slightly for better continent framing on compact previews
  const cropTopFrac = 0.04;
  const cropBotFrac = 0.14;
  const usableH = 1 - cropTopFrac - cropBotFrac;
  ctx.drawImage(
    mapCanvas,
    0,
    mapCanvas.height * cropTopFrac,
    mapCanvas.width,
    mapCanvas.height * usableH,
    0,
    0,
    w,
    h
  );

  // Compute marker positions matching the crop
  const markers = (activeCountries || []).map((c) => {
    const x = ((c.lon + 180) / 360) * w;
    const rawYFrac = (90 - c.lat) / 180;
    const y = ((rawYFrac - cropTopFrac) / usableH) * h;
    const r = Math.min(11, Math.max(4.5, 4 + Math.sqrt(c.count || 1) * 1.8));
    return { ...c, x, y, r };
  });

  // Draw glowing fiery radar hotspot markers
  markers.forEach((m) => {
    const color = SEV_COLORS[m.max_severity] || SEV_COLORS.info;
    const glow = ctx.createRadialGradient(m.x, m.y, m.r * 0.3, m.x, m.y, m.r * 3.4);
    glow.addColorStop(0, `${color}CC`);
    glow.addColorStop(0.45, `${color}55`);
    glow.addColorStop(1, `${color}00`);
    ctx.beginPath();
    ctx.arc(m.x, m.y, m.r * 3.4, 0, Math.PI * 2);
    ctx.fillStyle = glow;
    ctx.fill();

    // Crisp beacon ring
    ctx.beginPath();
    ctx.arc(m.x, m.y, m.r * 1.45, 0, Math.PI * 2);
    ctx.strokeStyle = `${color}AA`;
    ctx.lineWidth = 1.2;
    ctx.stroke();

    // Solid core with bright white center rim
    ctx.beginPath();
    ctx.arc(m.x, m.y, m.r * 0.85, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = '#FFFFFF';
    ctx.stroke();
  });

  const tip = ensureTooltip(container);
  const hitTest = (e) => {
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    for (const m of markers) {
      if (Math.hypot(mx - m.x, my - m.y) <= m.r + 7) return { m, mx, my };
    }
    return null;
  };

  canvas.addEventListener('pointermove', (e) => {
    const hit = hitTest(e);
    if (hit) {
      canvas.style.cursor = 'pointer';
      tip.hidden = false;
      tip.textContent = `${hit.m.country_name} (${hit.m.country_code}): ${hit.m.count} record(s) · ${String(hit.m.max_severity || 'info').toUpperCase()}`;
      tip.style.left = `${Math.min(w - 190, Math.max(8, hit.mx + 12))}px`;
      tip.style.top = `${Math.max(8, hit.my - 32)}px`;
    } else {
      canvas.style.cursor = 'default';
      tip.hidden = true;
    }
  });
  canvas.addEventListener('pointerleave', () => { tip.hidden = true; });
  canvas.addEventListener('click', (e) => {
    const hit = hitTest(e);
    if (hit && onCountryClick) onCountryClick(hit.m);
  });

  if (showLegend) {
    const legend = document.createElement('div');
    legend.className = 'tv-map-legend';
    legend.innerHTML = `<span style="opacity:.85">${(worldData.countries || []).length} countries rendered</span>` +
      Object.entries(SEV_COLORS)
        .filter(([k]) => k !== 'info')
        .map(([k, col]) => `<span><i style="background:${col}"></i>${k}</span>`)
        .join('');
    container.appendChild(legend);
  }
  void isDarkTheme;
}

/**
 * Render an interactive Three.js 3D globe textured with ALL world countries and crisp borders.
 * Returns a cleanup function that cancels animation frames.
 */
export async function renderThreeWorldGlobe(
  container,
  activeCountries = [],
  { interactive = true, autoRotateSpeed = 0.0018, cameraZ = 3.05, onCountryClick = null } = {}
) {
  if (!container || !window.THREE) return () => {};
  const worldData = await loadWorldCountries();

  container.querySelectorAll('canvas, .tv-map-tooltip').forEach((n) => n.remove());

  const w = Math.max(container.clientWidth || 640, 240);
  const h = Math.max(container.clientHeight || 360, 180);
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(42, w / h, 0.1, 100);
  camera.position.z = cameraZ;

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setSize(w, h);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  container.appendChild(renderer.domElement);

  // High-resolution equirectangular canvas texture with ALL countries + borders
  const texCanvas = drawEquirectangularCanvas(worldData, activeCountries, {
    width: 2048,
    height: 1024,
    dark: true,
  });
  const earthTex = new THREE.CanvasTexture(texCanvas);
  earthTex.colorSpace = THREE.SRGBColorSpace || undefined;
  earthTex.anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());

  const globe = new THREE.Mesh(
    new THREE.SphereGeometry(1, 64, 64),
    new THREE.MeshPhongMaterial({
      map: earthTex,
      shininess: 14,
      specular: new THREE.Color(0x224477),
    })
  );
  // Rotate so Americas / Europe / Africa / Asia show immediately on load
  globe.rotation.y = -Math.PI * 0.55;
  scene.add(globe);

  // Subtle atmospheric halo
  const halo = new THREE.Mesh(
    new THREE.SphereGeometry(1.06, 48, 48),
    new THREE.MeshBasicMaterial({
      color: 0x60a5fa,
      transparent: true,
      opacity: 0.11,
      side: THREE.BackSide,
    })
  );
  scene.add(halo);

  // Country centroid markers (only for explicitly located records)
  const markerMeshes = [];
  (activeCountries || []).forEach((c) => {
    const phi = (90 - c.lat) * (Math.PI / 180);
    const theta = (c.lon + 180) * (Math.PI / 180);
    const rad = Math.min(0.055, 0.022 + Math.sqrt(c.count || 1) * 0.008);
    const color = SEV_HEX[c.max_severity] || SEV_HEX.info;

    const dot = new THREE.Mesh(
      new THREE.SphereGeometry(rad, 16, 16),
      new THREE.MeshBasicMaterial({ color })
    );
    dot.position.set(
      -1.018 * Math.sin(phi) * Math.cos(theta),
      1.018 * Math.cos(phi),
      1.018 * Math.sin(phi) * Math.sin(theta)
    );
    dot.userData = c;
    globe.add(dot);
    markerMeshes.push(dot);

    const ring = new THREE.Mesh(
      new THREE.SphereGeometry(rad * 1.65, 14, 14),
      new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.3 })
    );
    ring.position.copy(dot.position);
    globe.add(ring);
  });

  scene.add(new THREE.AmbientLight(0xdceaff, 1.05));
  const dl = new THREE.DirectionalLight(0xffffff, 0.9);
  dl.position.set(4, 2.5, 5);
  scene.add(dl);

  const tip = ensureTooltip(container);
  let dragging = false;
  let moved = false;
  let prev = { x: 0, y: 0 };
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();

  const onDown = (e) => { dragging = true; moved = false; prev = { x: e.clientX, y: e.clientY }; };
  const onUp = () => { dragging = false; };
  const onMove = (e) => {
    const rect = renderer.domElement.getBoundingClientRect();
    if (interactive && dragging) {
      moved = true;
      globe.rotation.y += (e.clientX - prev.x) * 0.006;
      globe.rotation.x = Math.max(-1.2, Math.min(1.2, globe.rotation.x + (e.clientY - prev.y) * 0.006));
      prev = { x: e.clientX, y: e.clientY };
      tip.hidden = true;
      return;
    }
    pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(markerMeshes);
    if (hits.length) {
      const m = hits[0].object.userData;
      renderer.domElement.style.cursor = 'pointer';
      tip.hidden = false;
      tip.textContent = `${m.country_name} (${m.country_code}): ${m.count} record(s) · ${String(m.max_severity || 'info').toUpperCase()}`;
      tip.style.left = `${Math.min(w - 190, Math.max(8, e.clientX - rect.left + 12))}px`;
      tip.style.top = `${Math.max(8, e.clientY - rect.top - 32)}px`;
    } else {
      renderer.domElement.style.cursor = interactive ? 'grab' : 'default';
      tip.hidden = true;
    }
  };
  const onLeave = () => { tip.hidden = true; };
  const onWheel = (e) => {
    if (!interactive) return;
    e.preventDefault();
    camera.position.z = Math.max(1.7, Math.min(4.8, camera.position.z + e.deltaY * 0.002));
  };
  const onClick = (e) => {
    if (moved || !onCountryClick) return;
    const rect = renderer.domElement.getBoundingClientRect();
    pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(markerMeshes);
    if (hits.length) onCountryClick(hits[0].object.userData);
  };

  renderer.domElement.addEventListener('pointerdown', onDown);
  window.addEventListener('pointerup', onUp);
  renderer.domElement.addEventListener('pointermove', onMove);
  renderer.domElement.addEventListener('pointerleave', onLeave);
  renderer.domElement.addEventListener('wheel', onWheel, { passive: false });
  renderer.domElement.addEventListener('click', onClick);

  let animId = null;
  let stopped = false;
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const tick = () => {
    if (stopped) return;
    if (!dragging && !reduced) globe.rotation.y += autoRotateSpeed;
    renderer.render(scene, camera);
    animId = requestAnimationFrame(tick);
  };
  tick();

  return () => {
    stopped = true;
    if (animId) cancelAnimationFrame(animId);
    window.removeEventListener('pointerup', onUp);
    earthTex.dispose();
    renderer.dispose();
  };
}
