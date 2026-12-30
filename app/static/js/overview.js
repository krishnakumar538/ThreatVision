import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, renderError } from './core.js';
import { renderFlatWorldMap, renderThreeWorldGlobe } from './world-globe.js';

let sevChart = null;
let cleanupGlobe = null;
let previewMode = 'flat'; // 'flat' shows ALL 177 countries at once; toggle to 'globe' for 3D
let lastMapCountries = [];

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

async function loadOverview() {
  const days = document.getElementById('ov-days').value;
  const includeDemo = document.getElementById('ov-demo').checked;
  const kpiEl = document.getElementById('ov-kpis');
  const recentEl = document.getElementById('ov-recent');
  try {
    const [data, mapData] = await Promise.all([
      apiFetch(`/api/overview?days=${encodeURIComponent(days)}&include_demo=${includeDemo}`),
      apiFetch(`/api/map/markers?days=${encodeURIComponent(days || 365)}&include_demo=${includeDemo}`),
    ]);

    const c = data.counts;
    document.getElementById('ov-updated').textContent = `Last updated: ${fmtDate(data.last_updated)}`;
    document.getElementById('ov-activity-ts').textContent = fmtDate(data.last_updated);
    document.getElementById('ov-demo-banner').hidden = !(data.has_demo_data && includeDemo);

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
  } catch (err) {
    renderError(kpiEl, err.message, loadOverview);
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

document.getElementById('ov-days').addEventListener('change', loadOverview);
document.getElementById('ov-demo').addEventListener('change', loadOverview);
document.getElementById('ov-refresh').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  btn.textContent = 'Refreshing...';
  try {
    await apiFetch('/api/overview/refresh', { method: 'POST' });
    await loadOverview();
  } catch (err) {
    renderError(document.getElementById('ov-recent'), err.message, loadOverview);
  } finally {
    btn.disabled = false;
    btn.textContent = '↻ Refresh Feeds';
  }
});

window.addEventListener('tv:new_article', loadOverview);
loadOverview();
