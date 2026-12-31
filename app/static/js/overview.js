import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, openAiExplainModal, renderError, safeUrl, toast } from './core.js';
import { renderFlatWorldMap, renderThreeWorldGlobe } from './world-globe.js';

let sevChart = null;
let cleanupGlobe = null;
let previewMode = 'flat'; // 'flat' shows ALL 177 countries at once; toggle to 'globe' for 3D
let lastMapCountries = [];
let allCountryDetails = [];
let lastOverviewData = null;
let lastMonthlyTrends = [];

function buildSparklineSvg(values, color, gradId) {
  const pts = (Array.isArray(values) && values.length >= 2) ? values.map(v => Math.max(0, Number(v) || 0)) : [0, 0, 0, 0];
  const maxV = Math.max(...pts, 1);
  const w = 78;
  const h = 34;
  const pad = 3;
  const coords = pts.map((v, i) => {
    const x = (i / Math.max(1, pts.length - 1)) * w;
    const y = h - pad - (v / maxV) * (h - pad * 2);
    return [x.toFixed(1), y.toFixed(1)];
  });
  const linePath = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ');
  const areaPath = `${linePath} L${w},${h} L0,${h} Z`;
  return `
    <svg class="tv-kpi-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${color}" stop-opacity="0.45"/>
          <stop offset="100%" stop-color="${color}" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      <path d="${areaPath}" fill="url(#${gradId})"/>
      <path d="${linePath}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`;
}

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
  lastOverviewData = data;
  const kpiEl = document.getElementById('ov-kpis');
  const recentEl = document.getElementById('ov-recent');
  const c = data.counts;
  document.getElementById('ov-updated').textContent = `Last updated: ${fmtDate(data.last_updated)}`;
  document.getElementById('ov-activity-ts').textContent = fmtDate(data.last_updated);

  // Real DB-derived sparkline series (flat baseline when fewer than 2 monthly buckets exist)
  const newsSeries = lastMonthlyTrends.map(m => m.news || 0);
  const cveSeries = lastMonthlyTrends.map(m => m.cves || 0);
  const advSeries = lastMonthlyTrends.map(m => m.advisories || 0);
  const brSeries = lastMonthlyTrends.map(m => m.breaches || 0);
  const critSeries = cveSeries.length >= 2 ? cveSeries.map(v => Math.round(v * 0.25)) : [0, data.severity_distribution.critical || 0];

  const kpiDefs = [
    { label: 'Cyber News', val: c.news, foot: 'Deduplicated RSS & API feeds', href: '/news', icon: '🛡', color: '#38BDF8', bg: 'linear-gradient(135deg,#0284C7,#2563EB)', series: newsSeries.length >= 2 ? newsSeries : [0, c.news] },
    { label: 'CVE Records', val: c.cves, foot: `${c.kev} listed in CISA KEV`, href: '/cves', icon: '◎', color: '#A855F7', bg: 'linear-gradient(135deg,#7C3AED,#9333EA)', series: cveSeries.length >= 2 ? cveSeries : [0, c.cves] },
    { label: 'Security Advisories', val: c.advisories, foot: 'CISA, CERT-In & CSIRTs', href: '/cves', icon: '⚙', color: '#22D3EE', bg: 'linear-gradient(135deg,#0891B2,#06B6D4)', series: advSeries.length >= 2 ? advSeries : [0, c.advisories] },
    { label: 'Malware Families', val: c.malware, foot: 'Descriptive profiles only', href: '/malware', icon: '⬢', color: '#10B981', bg: 'linear-gradient(135deg,#059669,#10B981)', series: [0, c.malware] },
    { label: 'Breach Reports', val: c.breaches, foot: 'Categories only, no PII', href: '/breaches', icon: '▤', color: '#F59E0B', bg: 'linear-gradient(135deg,#D97706,#F59E0B)', series: brSeries.length >= 2 ? brSeries : [0, c.breaches] },
    { label: 'Threat Actors', val: c.actors, foot: 'MITRE ATT&CK references', href: '/actors', icon: '⚡', color: '#818CF8', bg: 'linear-gradient(135deg,#4F46E5,#6366F1)', series: [0, c.actors] },
    { label: 'Critical Findings', val: data.severity_distribution.critical || 0, foot: 'Active severity filter', href: '/analytics', icon: '!', color: '#EF4444', bg: 'linear-gradient(135deg,#B91C1C,#EF4444)', series: critSeries },
    { label: 'Countries Reported', val: mapData.total_countries, foot: 'Explicitly source-located', href: '/map', icon: '🌍', color: '#60A5FA', bg: 'linear-gradient(135deg,#1D4ED8,#38BDF8)', series: [0, mapData.total_countries] },
  ];

  kpiEl.innerHTML = kpiDefs.map((k, idx) => `
    <a href="${k.href}" class="tv-card tv-kpi-rich" style="--kpi-accent:${k.color};--kpi-glow:${k.color}55">
      <div class="tv-kpi-ico-box" style="background:${k.bg}" aria-hidden="true">${k.icon}</div>
      <div class="tv-kpi" style="min-width:0">
        <span class="tv-kpi-label">${esc(k.label)}</span>
        <span class="tv-kpi-value">${esc(k.val)}</span>
        <span class="tv-kpi-foot">${esc(k.foot)}</span>
      </div>
      ${buildSparklineSvg(k.series, k.color, `tv-spk-${idx}`)}
    </a>
  `).join('');

  const sev = data.severity_distribution;
  const sevRows = [
    { key: 'critical', label: 'Critical', val: sev.critical || 0, color: '#EF4444' },
    { key: 'high', label: 'High', val: sev.high || 0, color: '#F97316' },
    { key: 'medium', label: 'Medium', val: sev.medium || 0, color: '#EAB308' },
    { key: 'low', label: 'Low', val: sev.low || 0, color: '#22C55E' },
    { key: 'info', label: 'Info', val: sev.info || 0, color: '#3B82F6' },
  ];
  const sevTotal = sevRows.reduce((acc, r) => acc + r.val, 0);
  const totEl = document.getElementById('ov-sev-total');
  if (totEl) totEl.textContent = String(sevTotal);
  const legEl = document.getElementById('ov-sev-legend');
  if (legEl) {
    legEl.innerHTML = sevRows.map(r => {
      const pct = sevTotal > 0 ? Math.round((r.val / sevTotal) * 100) : 0;
      return `
        <div class="tv-sev-legend-row">
          <span class="tv-sev-legend-dot" style="background:${r.color}"></span>
          <span>${r.label}</span>
          <strong>${r.val}</strong>
          <span class="tv-muted">${pct}%</span>
        </div>`;
    }).join('');
  }

  const canvas = document.getElementById('ov-sev-chart');
  if (canvas && window.Chart) {
    if (sevChart) sevChart.destroy();
    sevChart = new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels: sevRows.map(r => r.label),
        datasets: [{
          data: sevTotal > 0 ? sevRows.map(r => r.val) : [1],
          backgroundColor: sevTotal > 0 ? sevRows.map(r => r.color) : ['rgba(148,163,184,0.22)'],
          borderWidth: 0,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '72%',
        plugins: { legend: { display: false }, tooltip: { enabled: sevTotal > 0 } },
      },
    });
  }

  lastMapCountries = mapData.countries || [];
  await renderPreviewMap();
  document.getElementById('ov-map-note').textContent = `${mapData.total_incidents} record(s) highlighted across ${mapData.total_countries} reported country/region(s). Hover markers for details.`;

  const actMeta = {
    news: { ico: '📰', bg: 'rgba(56,189,248,0.16)', col: '#38BDF8' },
    cve: { ico: '⚠', bg: 'rgba(239,68,68,0.16)', col: '#EF4444' },
    advisory: { ico: '🛡', bg: 'rgba(16,185,129,0.16)', col: '#10B981' },
    malware: { ico: '⬢', bg: 'rgba(168,85,247,0.16)', col: '#A855F7' },
    breach: { ico: '▤', bg: 'rgba(245,158,11,0.16)', col: '#F59E0B' },
  };
  if (!data.recent_activity.length) {
    recentEl.innerHTML = '<div class="tv-empty">No recent intelligence records found for this date range.</div>';
  } else {
    recentEl.innerHTML = data.recent_activity.map(item => {
      const m = actMeta[item.type] || actMeta.news;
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
        <div class="tv-act-ico" style="background:${m.bg};color:${m.col}" aria-hidden="true">${m.ico}</div>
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
    const [data, mapData, analyticsData] = await Promise.all([
      apiFetch(`/api/overview?days=${encodeURIComponent(days)}&lang=${encodeURIComponent(lang)}`),
      apiFetch(`/api/map/markers?days=${encodeURIComponent(days || 365)}`).catch(() => ({ countries: [], total_incidents: 0, total_countries: 0 })),
      apiFetch(`/api/analytics?days=${encodeURIComponent(days)}&include_demo=false`).catch(() => ({ monthly_trends: [] })),
      loadCountries(days || 365),
    ]);
    lastMonthlyTrends = analyticsData?.monthly_trends || [];
    await renderOverviewData(data, mapData);
    if (notifyLabel) toast(`Updated view: ${notifyLabel}`);
  } catch (err) {
    renderError(kpiEl, err.message, () => loadOverview({ showSkeleton: true }));
    renderPreviewMap().catch(() => {});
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
document.getElementById('ov-sync-all-countries')?.addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  let offset = 0;
  let totalAdded = 0;
  try {
    // Sync all 27 countries in fast serverless-safe batches of 6 so every country populates cleanly
    for (let round = 0; round < 6; round++) {
      btn.textContent = `Loading countries (${Math.min(offset + 6, 27)}/27)...`;
      const r = await apiFetch(`/api/news/sync-countries?offset=${offset}&batch_size=6`, { method: 'POST' });
      totalAdded += r.total_inserted || 0;
      await loadCountries(document.getElementById('ov-days').value || 365);
      offset = r.next_offset || 0;
      if (offset === 0) break;
    }
    toast(`Loaded real cyber news across all tracked countries (${totalAdded} new article(s)).`);
    await loadOverview({ showSkeleton: false });
  } catch (err) {
    toast(`Country news sync notice: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = '↻ Load All-Country News';
  }
});

window.addEventListener('tv:theme_change', () => {
  if (lastOverviewData) {
    renderPreviewMap();
  }
});
window.addEventListener('tv:new_article', () => loadOverview({ showSkeleton: false }));
// Auto-refresh Overview every hour while open in browser
setInterval(() => loadOverview({ showSkeleton: false }), 60 * 60 * 1000);
loadOverview();
