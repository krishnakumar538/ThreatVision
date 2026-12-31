import { apiFetch, esc, renderError, toast } from './core.js';

const charts = {};
const anParams = new URLSearchParams(window.location.search);
const anDaysSel = document.getElementById('an-days');
if (anDaysSel && anParams.has('days')) {
  const wanted = anParams.get('days');
  if ([...anDaysSel.options].some(o => o.value === wanted)) anDaysSel.value = wanted;
}

function makeChart(id, cfg) {
  if (!window.Chart) return;
  const el = document.getElementById(id);
  if (!el) return;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(el, cfg);
}

async function loadAnalytics() {
  const days = document.getElementById('an-days').value;
  const anomEl = document.getElementById('an-anomalies');
  try {
    const data = await apiFetch(`/api/analytics?days=${encodeURIComponent(days)}&include_demo=false`);
    const monthly = data.monthly_trends || [];
    makeChart('an-monthly-chart', {
      type: 'line',
      data: {
        labels: monthly.map(m => m.month),
        datasets: [
          { label: 'CVEs', data: monthly.map(m => m.cves), borderColor: '#DC2626', tension: 0.35 },
          { label: 'News', data: monthly.map(m => m.news), borderColor: '#164E9B', tension: 0.35 },
          { label: 'Advisories', data: monthly.map(m => m.advisories), borderColor: '#EA580C', tension: 0.35 },
          { label: 'Breaches', data: monthly.map(m => m.breaches), borderColor: '#CA8A04', tension: 0.35 },
        ],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom' } } },
    });

    const sev = data.severity_distribution || {};
    makeChart('an-sev-chart', {
      type: 'bar',
      data: {
        labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
        datasets: [{
          label: 'Records',
          data: [sev.critical, sev.high, sev.medium, sev.low, sev.info],
          backgroundColor: ['#DC2626', '#EA580C', '#CA8A04', '#16A34A', '#2563EB'],
          borderRadius: 6,
        }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
    });

    const mal = data.malware_categories || {};
    makeChart('an-mal-chart', {
      type: 'doughnut',
      data: {
        labels: Object.keys(mal),
        datasets: [{ data: Object.values(mal), backgroundColor: ['#164E9B', '#DC2626', '#EA580C', '#60A5FA', '#16A34A', '#CA8A04'], borderWidth: 0 }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom' } } },
    });

    const cd = data.country_distribution || {};
    makeChart('an-country-chart', {
      type: 'bar',
      data: {
        labels: Object.keys(cd),
        datasets: [{ label: 'Records', data: Object.values(cd), backgroundColor: '#164E9B', borderRadius: 6 }],
      },
      options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
    });

    anomEl.innerHTML = (data.anomalies || []).map(a => `
      <div class="tv-row" style="justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--tv-border)">
        <div><strong>${esc(a.label)}</strong><div class="tv-muted" style="font-size:12px">${esc(a.detail)}</div></div>
        <span class="tv-chip">${esc(a.status)}</span>
      </div>
    `).join('');
  } catch (err) {
    renderError(anomEl, err.message, loadAnalytics);
  }
}

document.getElementById('an-days').addEventListener('change', (e) => {
  const days = e.currentTarget.value;
  const label = e.currentTarget.options[e.currentTarget.selectedIndex]?.text || `${days} days`;
  const url = new URL(window.location.href);
  url.searchParams.set('days', days);
  window.history.replaceState({}, '', url.toString());
  toast(`Updated Analytics: ${label}`);
  loadAnalytics();
});
document.getElementById('an-export-csv').addEventListener('click', () => {
  const days = document.getElementById('an-days').value;
  const lang = document.documentElement.lang || 'en';
  window.location.href = `/api/analytics/export/csv?days=${encodeURIComponent(days)}&lang=${encodeURIComponent(lang)}&include_demo=false`;
});
document.getElementById('an-export-pdf').addEventListener('click', () => {
  const days = document.getElementById('an-days').value;
  const lang = document.documentElement.lang || 'en';
  window.location.href = `/api/analytics/export/pdf?days=${encodeURIComponent(days)}&lang=${encodeURIComponent(lang)}&include_demo=false`;
});

loadAnalytics();
