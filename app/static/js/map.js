import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, renderError, safeUrl } from './core.js';
import { renderFlatWorldMap, renderThreeWorldGlobe } from './world-globe.js';

let currentData = { countries: [], incidents: [] };
let cleanupGlobe = null;
let isListView = false;
let mapMode = 'globe'; // 'globe' (all-country textured Three.js) | 'flat' (all-country equirectangular)

function showCountryDetails(country) {
  const titleEl = document.getElementById('map-detail-title');
  const bodyEl = document.getElementById('map-detail-body');
  titleEl.textContent = `${country.country_name} (${country.country_code}) — ${country.count} record(s)`;
  bodyEl.innerHTML = country.items.map(it => `
    <div style="border:1px solid var(--tv-border);border-radius:8px;padding:10px 12px">
      <div class="tv-row" style="margin-bottom:4px">
        ${badgeSeverity(it.severity)}
        <span class="tv-chip">${esc(it.type)}</span>
        ${badgeSource(it.is_demo, it.source_name)}
      </div>
      <div style="font-weight:600;margin-bottom:4px">${esc(it.title)}</div>
      <div class="tv-muted" style="font-size:11.5px">${fmtDate(it.published_at)} · ${esc(it.source_name)}</div>
      ${it.source_url ? `<a href="${safeUrl(it.source_url)}" target="_blank" rel="noopener noreferrer" style="font-size:12px">View source ↗</a>` : ''}
    </div>
  `).join('');
}

function renderCountryListSummary(countries) {
  const bodyEl = document.getElementById('map-detail-body');
  if (!countries.length) {
    bodyEl.innerHTML = '<div class="tv-empty">No location-backed records match the current filters.</div>';
    return;
  }
  bodyEl.innerHTML = countries.map(c => `
    <button type="button" class="tv-btn" data-cc="${esc(c.country_code)}" style="justify-content:space-between;width:100%">
      <span><strong>${esc(c.country_name)}</strong> (${esc(c.country_code)})</span>
      <span class="tv-row">${badgeSeverity(c.max_severity)} <span class="tv-chip">${c.count}</span></span>
    </button>
  `).join('');
  bodyEl.querySelectorAll('[data-cc]').forEach(btn => {
    btn.addEventListener('click', () => {
      const found = countries.find(x => x.country_code === btn.dataset.cc);
      if (found) showCountryDetails(found);
    });
  });
}

async function drawMapVisual(countries) {
  const container = document.getElementById('map-globe');
  const overlay = container?.querySelector('.tv-globe-overlay');
  if (!container) return;
  if (cleanupGlobe) {
    cleanupGlobe();
    cleanupGlobe = null;
  }
  if (mapMode === 'flat') {
    if (overlay) overlay.hidden = true;
    await renderFlatWorldMap(container, countries, {
      showLegend: true,
      onCountryClick: showCountryDetails,
    });
  } else {
    container.querySelectorAll('.tv-map-legend').forEach(n => n.remove());
    if (overlay) overlay.hidden = false;
    cleanupGlobe = await renderThreeWorldGlobe(container, countries, {
      interactive: true,
      autoRotateSpeed: 0.0018,
      cameraZ: 3.05,
      onCountryClick: showCountryDetails,
    });
  }
}

function renderListTable(incidents) {
  const el = document.getElementById('map-list-body');
  if (!incidents.length) {
    el.innerHTML = '<div class="tv-empty">No location-backed records match these filters.</div>';
    return;
  }
  el.innerHTML = `
    <table class="tv-table">
      <thead><tr><th>Country</th><th>Category</th><th>Severity</th><th>Title</th><th>Source</th><th>Date</th></tr></thead>
      <tbody>
        ${incidents.map(it => `
          <tr>
            <td><strong>${esc(it.country_name)}</strong> (${esc(it.country_code)})</td>
            <td><span class="tv-chip">${esc(it.type)}</span></td>
            <td>${badgeSeverity(it.severity)}</td>
            <td>${esc(it.title)}</td>
            <td>${badgeSource(it.is_demo, it.source_name)}</td>
            <td class="tv-muted">${fmtDate(it.published_at)}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

async function loadMap() {
  const cat = document.getElementById('map-category').value;
  const sev = document.getElementById('map-severity').value;
  const days = document.getElementById('map-days').value;
  document.getElementById('map-days-label').textContent = `${days}d`;
  try {
    currentData = await apiFetch(`/api/map/markers?category=${encodeURIComponent(cat)}&severity=${encodeURIComponent(sev)}&days=${encodeURIComponent(days)}`);
    document.getElementById('map-stat-countries').textContent = currentData.total_countries;
    document.getElementById('map-stat-incidents').textContent = currentData.total_incidents;
    document.getElementById('map-stat-updated').textContent = fmtDate(currentData.last_updated);
    document.getElementById('map-detail-title').textContent = 'Reported Countries';
    renderCountryListSummary(currentData.countries);
    await drawMapVisual(currentData.countries);
    renderListTable(currentData.incidents);
  } catch (err) {
    renderError(document.getElementById('map-detail-body'), err.message, loadMap);
  }
}

document.getElementById('map-category').addEventListener('change', loadMap);
document.getElementById('map-severity').addEventListener('change', loadMap);
document.getElementById('map-days').addEventListener('input', loadMap);
document.getElementById('map-mode-toggle').addEventListener('click', (e) => {
  mapMode = mapMode === 'globe' ? 'flat' : 'globe';
  e.currentTarget.textContent = mapMode === 'globe' ? 'Flat World Map' : '3D Globe';
  if (!isListView) drawMapVisual(currentData.countries);
});
document.getElementById('map-view-toggle').addEventListener('click', (e) => {
  isListView = !isListView;
  document.getElementById('map-globe-panel').hidden = isListView;
  document.getElementById('map-list-panel').hidden = !isListView;
  e.currentTarget.textContent = isListView ? 'Map View' : 'List View';
  if (!isListView) drawMapVisual(currentData.countries);
});

let resizeTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (!isListView) drawMapVisual(currentData.countries);
  }, 180);
});

loadMap();
