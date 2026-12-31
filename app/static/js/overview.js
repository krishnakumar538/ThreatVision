import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, renderError, toast } from './core.js';
import { renderFlatWorldMap, renderThreeWorldGlobe } from './world-globe.js';

let sevChart = null;
let cleanupGlobe = null;
let previewMode = 'flat'; // 'flat' shows ALL 177 countries at once; toggle to 'globe' for 3D
let lastMapCountries = [];

// Restore selected date range from URL query param on reload
const ovParams = new URLSearchParams(window.location.search);
const ovDaysSel = document.getElementById('ov-days');
if (ovDaysSel && ovParams.has('days')) {
  const wanted = ovParams.get('days');
  if ([...ovDaysSel.options].some(o => o.value === wanted)) ovDaysSel.value = wanted;
}

async function renderPreviewMap() {
  const container = document.getElementById('ov-globe-preview');
  if (!container) return;
  if (cleanupGlobe) {
    cleanupGlobe();
    cleanupGlobe = null;
  }
  if (previewMode === 'globe') {
    cleanupGlobe = await renderThreeWorldGlobe(container, lastMapCountries, {
      interactive: true,
      autoRotateSpeed: 0.0022,
      cameraZ: 2.95,
      onCountryClick: () => { window.location.href = '/map'; },
    });
  } else {
    await renderFlatWorldMap(container, lastMapCountries, {
      showLegend: true,
      onCountryClick: () => { window.location.href = '/map'; },
    });
  }
}

async function renderOverviewData(data, mapData) {
  const kpiEl = document.getElementById('ov-kpis');
  const recentEl = document.getElementById('ov-recent');
  const c = data.counts;
  document.getElementById('ov-updated').textContent = `Last updated: ${fmtDate(data.last_updated)}`;
  document.getElementById('ov-activity-ts').textContent = fmtDate(data.last_updated);

  kpiEl.innerHTML = [
    { label: 'Cyber News', val: c.news, foot: 'Deduplicated RSS & API feeds', href: '/news' },
    { label: 'CVE Records', val: c.cves, foot: `${c.kev} listed in CISA KEV`, href: '/cves' },
    { label: 'Security Advisories', val: c.advisories, foot: 'CISA, CERT-In & CSIRTs', href: '/cves' },
    { label: 'Malware Families', val: c.malware, foot: 'Descriptive profiles only', href: '/malware' },
    { label: 'Breach Reports', val: c.breaches, foot: 'Categories only, no PII', href: '/breaches' },
    { label: 'Threat Actors', val: c.actors, foot: 'MITRE ATT&CK references', href: '/actors' },
    { label: 'Critical Findings', val: data.severity_distribution.critical || 0, foot: 'Active severity filter', href: '/analytics' },
    { label: 'Countries Reported', val: mapData.total_countries, foot: 'Explicitly source-located', href: '/map' },
  ].map(k => `
    <a href="${k.href}" class="tv-card tv-kpi" style="text-decoration:none;color:inherit">
      <span class="tv-kpi-label">${esc(k.label)}</span>
      <span class="tv-kpi-value">${esc(k.val)}</span>
      <span class="tv-kpi-foot">${esc(k.foot)}</span>
    </a>
  `).join('');

  const sev = data.severity_distribution;
  const canvas = document.getElementById('ov-sev-chart');
  if (canvas && window.Chart) {
    if (sevChart) sevChart.destroy();
    sevChart = new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
        datasets: [{
          data: [sev.critical, sev.high, sev.medium, sev.low, sev.info],
          backgroundColor: ['#DC2626', '#EA580C', '#CA8A04', '#16A34A', '#2563EB'],
          borderWidth: 0,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: { legend: { position: 'bottom' } },
      },
    });
  }

  lastMapCountries = mapData.countries || [];
  await renderPreviewMap();
  document.getElementById('ov-map-note').textContent = `${mapData.total_incidents} record(s) highlighted across ${mapData.total_countries} reported country/region(s). Hover markers for details.`;

  if (!data.recent_activity.length) {
    recentEl.innerHTML = '<div class="tv-empty">No recent intelligence records found for this date range.</div>';
  } else {
    recentEl.innerHTML = data.recent_activity.map(item => {
      let href = '/news';
      if (item.type === 'news') {
        href = `/news?q=${encodeURIComponent(item.title || '')}`;
      } else if (item.type === 'cve') {
        const cveMatch = String(item.title || '').match(/CVE-\d{4}-\d{4,}/i);
        href = cveMatch ? `/cves?q=${encodeURIComponent(cveMatch[0])}` : '/cves';
      } else if (item.type === 'advisory') {
        href = `/cves?tab=advisories&q=${encodeURIComponent(item.title || '')}`;
      }
      return `
      <a href="${href}" class="tv-activity-row">
        <div style="min-width:0;flex:1">
          <div style="font-weight:600">${esc(item.title)}</div>
          <div class="tv-muted" style="font-size:11.5px">${esc(item.type.toUpperCase())} · ${esc(item.source)} · ${fmtDate(item.ts)}</div>
        </div>
        <div class="tv-row" style="flex-shrink:0">${badgeSeverity(item.severity)} ${badgeSource(item.is_demo, item.source)} <span class="tv-muted" aria-hidden="true">→</span></div>
      </a>
    `;
    }).join('');
  }
}

async function loadOverview({ showSkeleton = false, notifyLabel = null } = {}) {
  const daysEl = document.getElementById('ov-days');
  const days = daysEl.value;
  const kpiEl = document.getElementById('ov-kpis');
  const lang = document.documentElement.lang || 'en';
  if (showSkeleton) {
    kpiEl.innerHTML = '<div class="tv-card tv-skeleton" style="height:98px"></div>'.repeat(4);
  }
  try {
    const [data, mapData] = await Promise.all([
      apiFetch(`/api/overview?days=${encodeURIComponent(days)}&lang=${encodeURIComponent(lang)}`),
      apiFetch(`/api/map/markers?days=${encodeURIComponent(days || 365)}`),
    ]);
    await renderOverviewData(data, mapData);
    if (notifyLabel) toast(`Updated view: ${notifyLabel}`);
  } catch (err) {
    renderError(kpiEl, err.message, () => loadOverview({ showSkeleton: true }));
  }
}

document.getElementById('ov-map-mode')?.addEventListener('click', (e) => {
  previewMode = previewMode === 'flat' ? 'globe' : 'flat';
  e.currentTarget.textContent = previewMode === 'flat' ? '3D Globe' : 'Flat Map';
  renderPreviewMap();
});

let resizeTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => { if (previewMode === 'flat') renderPreviewMap(); }, 180);
});

document.getElementById('ov-days').addEventListener('change', (e) => {
  const days = e.currentTarget.value;
  const label = e.currentTarget.options[e.currentTarget.selectedIndex]?.text || `${days} days`;
  const url = new URL(window.location.href);
  url.searchParams.set('days', days);
  window.history.replaceState({}, '', url.toString());
  loadOverview({ showSkeleton: true, notifyLabel: label });
});
document.getElementById('ov-refresh').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  const days = document.getElementById('ov-days').value;
  const lang = document.documentElement.lang || 'en';
  btn.disabled = true;
  btn.textContent = 'Syncing feeds...';
  try {
    const res = await apiFetch(`/api/overview/refresh?days=${encodeURIComponent(days)}&lang=${encodeURIComponent(lang)}`, { method: 'POST' });
    const mapData = await apiFetch(`/api/map/markers?days=${encodeURIComponent(days || 365)}`);
    await renderOverviewData(res.stats, mapData);
    const added = res.sync?.total_inserted ?? res.sync?.news_rss?.total_inserted ?? 0;
    toast(`Feeds refreshed (${added} new article(s)).`);
  } catch (err) {
    toast(`Sync notice: ${err.message}. Reloading latest saved data...`);
    await loadOverview({ showSkeleton: false });
  } finally {
    btn.disabled = false;
    btn.textContent = '↻ Refresh Feeds';
  }
});

window.addEventListener('tv:new_article', loadOverview);
// Auto-refresh Overview every hour while open in browser
setInterval(loadOverview, 60 * 60 * 1000);
loadOverview();
