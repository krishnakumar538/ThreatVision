import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, openAiExplainModal, renderError, safeUrl, toast } from './core.js';
import { renderFlatWorldMap, renderThreeWorldGlobe } from './world-globe.js';

let sevChart = null;
let cleanupGlobe = null;
let previewMode = 'flat'; // 'flat' shows ALL 177 countries at once; toggle to 'globe' for 3D
let lastMapCountries = [];
let allCountryDetails = [];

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

function renderCountryDetailsTable() {
  const wrap = document.getElementById('ov-countries-table');
  if (!wrap) return;
  const q = (document.getElementById('ov-country-filter')?.value || '').trim().toLowerCase();
  const reportedOnly = !!document.getElementById('ov-country-reported-only')?.checked;
  const rows = allCountryDetails.filter(c => {
    if (reportedOnly && c.total === 0) return false;
    if (q && !c.country_name.toLowerCase().includes(q) && !c.country_code.toLowerCase().includes(q)) return false;
    return true;
  });
  if (!rows.length) {
    wrap.innerHTML = '<div class="tv-empty">No countries matched the current filter.</div>';
    return;
  }
  wrap.innerHTML = `
    <table class="tv-table">
      <thead>
        <tr>
          <th>Country</th>
          <th>Total</th>
          <th>News</th>
          <th>Advisories</th>
          <th>Breaches</th>
          <th>Malware</th>
          <th>Actors</th>
          <th>Severity</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        ${rows.map(c => `
          <tr>
            <td><strong>${esc(c.country_name)}</strong> <span class="tv-chip tv-mono">${esc(c.country_code)}</span></td>
            <td><strong>${c.total}</strong></td>
            <td>${c.news}</td>
            <td>${c.advisories}</td>
            <td>${c.breaches}</td>
            <td>${c.malware}</td>
            <td>${c.actors}</td>
            <td>${c.total > 0 ? badgeSeverity(c.max_severity) : '<span class="tv-muted" style="font-size:11.5px">No reports</span>'}</td>
            <td style="white-space:nowrap">
              <button type="button" class="tv-btn tv-btn-sm" data-cnews="${esc(c.country_name)}">Cyber News</button>
              <a class="tv-btn tv-btn-sm tv-btn-ghost" href="/news?country=${encodeURIComponent(c.country_name)}">Open ↗</a>
            </td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
  wrap.querySelectorAll('[data-cnews]').forEach(btn => {
    btn.addEventListener('click', () => {
      const inp = document.getElementById('ov-country-input');
      if (inp) inp.value = btn.dataset.cnews;
      searchCountryNews(btn.dataset.cnews);
      document.getElementById('ov-country-news-form')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  });
}

async function searchCountryNews(countryQuery) {
  const q = String(countryQuery || '').trim();
  const box = document.getElementById('ov-country-news-box');
  const clearBtn = document.getElementById('ov-country-clear');
  if (!box) return;
  if (!q) {
    box.hidden = true;
    if (clearBtn) clearBtn.hidden = true;
    return;
  }
  box.hidden = false;
  if (clearBtn) clearBtn.hidden = false;
  box.innerHTML = '<div class="tv-skeleton" style="height:64px"></div>';
  try {
    const lang = document.documentElement.lang || 'en';
    const data = await apiFetch(`/api/news?country=${encodeURIComponent(q)}&per_page=8&lang=${encodeURIComponent(lang)}`);
    if (!data.items.length) {
      box.innerHTML = `<div class="tv-empty" style="padding:18px">No verified cyber news currently mentions <strong>${esc(q)}</strong>. <a href="/news">Browse all cyber news →</a></div>`;
      return;
    }
    box.innerHTML = `
      <div class="tv-row" style="justify-content:space-between;margin-bottom:8px">
        <span style="font-weight:700;font-size:13px">${data.total} cyber news article(s) matching "${esc(q)}"</span>
        <a class="tv-btn tv-btn-sm" href="/news?country=${encodeURIComponent(q)}">View all in Cyber News →</a>
      </div>
      <div class="tv-stack" style="gap:8px">
        ${data.items.map(it => `
          <div style="border:1px solid var(--tv-border);border-radius:8px;padding:10px 12px;background:var(--tv-surface-subtle)">
            <div class="tv-row" style="margin-bottom:4px">
              ${badgeSeverity(it.severity)}
              ${badgeSource(it.is_demo, it.source_name)}
              ${it.translated_to ? `<span class="tv-chip">${esc(it.translated_to.toUpperCase())}</span>` : ''}
              <span class="tv-spacer"></span>
              <span class="tv-muted" style="font-size:11px">${fmtDate(it.published_at)}</span>
            </div>
            <div style="font-weight:600;margin-bottom:4px"><a href="${safeUrl(it.url)}" target="_blank" rel="noopener noreferrer">${esc(it.title)}</a></div>
            <div class="tv-muted" style="font-size:12px;margin-bottom:6px">${esc((it.summary || '').slice(0, 180))}</div>
            <button type="button" class="tv-btn tv-btn-ai tv-btn-sm" data-c-ai="${it.id}" data-title="${esc(it.title)}">✦ Explain with AI</button>
          </div>
        `).join('')}
      </div>
    `;
    box.querySelectorAll('[data-c-ai]').forEach(b => b.addEventListener('click', () => openAiExplainModal('news', b.dataset.cAi, b.dataset.title)));
  } catch (err) {
    renderError(box, err.message, () => searchCountryNews(q));
  }
}

async function loadCountries(days) {
  try {
    const res = await apiFetch(`/api/overview/countries?days=${encodeURIComponent(days || 365)}`);
    allCountryDetails = res.countries || [];
    const dl = document.getElementById('ov-country-datalist');
    if (dl) {
      dl.innerHTML = allCountryDetails.map(c => `<option value="${esc(c.country_name)}">${esc(c.country_code)} (${c.total} reports)</option>`).join('');
    }
    const sum = document.getElementById('ov-countries-summary');
    if (sum) {
      sum.textContent = `${res.total_countries} tracked countries · ${res.reported_countries} with explicitly source-located records.`;
    }
    renderCountryDetailsTable();
  } catch (_) {}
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
      loadCountries(days || 365),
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

document.getElementById('ov-country-news-form')?.addEventListener('submit', (e) => {
  e.preventDefault();
  searchCountryNews(document.getElementById('ov-country-input')?.value || '');
});
document.getElementById('ov-country-clear')?.addEventListener('click', () => {
  const inp = document.getElementById('ov-country-input');
  if (inp) inp.value = '';
  searchCountryNews('');
});
document.getElementById('ov-country-filter')?.addEventListener('input', renderCountryDetailsTable);
document.getElementById('ov-country-reported-only')?.addEventListener('change', renderCountryDetailsTable);

window.addEventListener('tv:new_article', () => loadOverview({ showSkeleton: false }));
// Auto-refresh Overview every hour while open in browser
setInterval(() => loadOverview({ showSkeleton: false }), 60 * 60 * 1000);
loadOverview();
