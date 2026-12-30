import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, openAiExplainModal, renderError, safeUrl, saveReport } from './core.js';

async function loadBreaches(page = 1) {
  const q = document.getElementById('br-q').value.trim();
  const sector = document.getElementById('br-sector').value;
  const sev = document.getElementById('br-sev').value;
  const list = document.getElementById('br-list');
  list.innerHTML = '<div class="tv-card tv-skeleton" style="height:120px"></div>';
  try {
    const data = await apiFetch(`/api/breaches?page=${page}&q=${encodeURIComponent(q)}&sector=${encodeURIComponent(sector)}&severity=${encodeURIComponent(sev)}`);
    if (!data.items.length) {
      list.innerHTML = '<div class="tv-card tv-empty">No public breach reports matched your filters.</div>';
      return;
    }
    list.innerHTML = data.items.map(b => `
      <div class="tv-card tv-stack" style="gap:10px">
        <div class="tv-row" style="justify-content:space-between">
          <div>
            <h3 style="margin:0;font-size:15.5px">${esc(b.organization)} — ${esc(b.title)}</h3>
            <div class="tv-muted" style="font-size:11.5px">${esc(b.sector)} · Published ${fmtDate(b.published_at)} ${b.country_name ? `· ${esc(b.country_name)}` : ''}</div>
          </div>
          <div class="tv-row">${badgeSeverity(b.severity)} ${badgeSource(b.is_demo, b.source_name)}</div>
        </div>
        <p style="margin:0">${esc(b.description)}</p>
        <div class="tv-row">
          <strong style="font-size:12px">Affected categories:</strong>
          ${(b.affected_data_categories || []).map(c => `<span class="tv-chip">${esc(c)}</span>`).join('')}
        </div>
        ${b.prevention_recommendations ? `<div class="tv-muted" style="font-size:12.5px"><strong>Guidance:</strong> ${esc(b.prevention_recommendations)}</div>` : ''}
        <div class="tv-row">
          <button class="tv-btn tv-btn-ai tv-btn-sm" data-ai="${b.id}" data-title="${esc(b.organization)}">✦ Explain with AI</button>
          <button class="tv-btn tv-btn-sm" data-save="${b.id}">Save Report</button>
          ${b.official_report_url ? `<a class="tv-btn tv-btn-sm tv-btn-ghost" href="${safeUrl(b.official_report_url)}" target="_blank" rel="noopener noreferrer">Official Report ↗</a>` : ''}
        </div>
      </div>
    `).join('');
    list.querySelectorAll('[data-ai]').forEach(b => b.addEventListener('click', () => openAiExplainModal('breaches', b.dataset.ai, b.dataset.title)));
    list.querySelectorAll('[data-save]').forEach(b => b.addEventListener('click', () => saveReport('breach', b.dataset.save, b)));
    document.getElementById('br-pager').innerHTML = `<span class="tv-muted">Showing ${data.items.length} of ${data.total} public breach disclosures</span>`;
  } catch (err) {
    renderError(list, err.message, () => loadBreaches(page));
  }
}

document.getElementById('br-search-btn').addEventListener('click', () => loadBreaches(1));
document.getElementById('br-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadBreaches(1); });
loadBreaches(1);
