import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, renderError, safeUrl, toast } from './core.js';

async function loadCollections() {
  const data = await apiFetch('/api/reports/collections');
  const sel = document.getElementById('rep-coll');
  const cur = sel.value;
  sel.innerHTML = '<option value="">All collections</option>' + data.items.map(c => `<option value="${c.id}">${esc(c.name)} (${c.count})</option>`).join('');
  sel.value = cur;
  const list = document.getElementById('coll-list');
  list.innerHTML = data.items.length
    ? data.items.map(c => `<div class="tv-row" style="justify-content:space-between"><span>${esc(c.name)}</span><span class="tv-chip">${c.count}</span></div>`).join('')
    : '<div class="tv-muted" style="font-size:12px">No custom collections yet.</div>';
}

async function loadExports() {
  const data = await apiFetch('/api/reports/exports');
  const el = document.getElementById('export-history');
  el.innerHTML = data.items.length
    ? data.items.slice(0, 8).map(e => `<div class="tv-muted" style="font-size:12px"><strong>${esc(e.export_type.toUpperCase())}</strong> · ${esc(e.label)} (${e.item_count} items) · ${fmtDate(e.created_at)}</div>`).join('')
    : '<div class="tv-muted" style="font-size:12px">No exports yet.</div>';
}

async function loadReports() {
  const q = document.getElementById('rep-q').value.trim();
  const type = document.getElementById('rep-type').value;
  const coll = document.getElementById('rep-coll').value;
  const el = document.getElementById('rep-list');
  try {
    const lang = document.documentElement.lang || 'en';
    const data = await apiFetch(`/api/reports?lang=${encodeURIComponent(lang)}&q=${encodeURIComponent(q)}&item_type=${encodeURIComponent(type)}&collection_id=${encodeURIComponent(coll)}`);
    if (!data.items.length) {
      el.innerHTML = '<div class="tv-card tv-empty">No saved reports yet. Use "Save Report" on any news, CVE, malware, breach, advisory, or actor card.</div>';
      return;
    }
    el.innerHTML = data.items.map(r => `
      <div class="tv-card tv-stack" style="gap:8px">
        <div class="tv-row" style="justify-content:space-between">
          <div class="tv-row">${badgeSeverity(r.severity)} <span class="tv-chip">${esc(r.item_type)}</span> ${badgeSource(r.is_demo, r.source_name)}</div>
          <span class="tv-muted" style="font-size:11.5px">${fmtDate(r.created_at)}</span>
        </div>
        <h3 style="margin:0;font-size:15px">${esc(r.title)}</h3>
        <p class="tv-muted" style="margin:0">${esc(r.summary)}</p>
        ${r.notes ? `<div style="font-size:12.5px"><strong>Notes:</strong> ${esc(r.notes)}</div>` : ''}
        <div class="tv-row">
          ${r.source_url ? `<a class="tv-btn tv-btn-sm tv-btn-ghost" href="${safeUrl(r.source_url)}" target="_blank" rel="noopener noreferrer">Source ↗</a>` : ''}
          <button class="tv-btn tv-btn-sm" data-del="${r.id}">Remove</button>
        </div>
      </div>
    `).join('');
    el.querySelectorAll('[data-del]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch(`/api/reports/${b.dataset.del}`, { method: 'DELETE' });
      toast('Saved report removed.');
      loadReports();
      loadCollections();
    }));
  } catch (err) {
    renderError(el, err.message, loadReports);
  }
}

document.getElementById('coll-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const inp = document.getElementById('coll-name');
  try {
    await apiFetch('/api/reports/collections', { method: 'POST', body: { name: inp.value.trim() } });
    inp.value = '';
    toast('Collection created.');
    loadCollections();
  } catch (err) { toast(err.message); }
});

document.getElementById('rep-filter-btn').addEventListener('click', loadReports);
document.getElementById('rep-export-csv').addEventListener('click', () => {
  const lang = document.documentElement.lang || 'en';
  window.location.href = `/api/reports/export/csv?lang=${encodeURIComponent(lang)}`;
  setTimeout(loadExports, 1200);
});
document.getElementById('rep-export-pdf').addEventListener('click', () => {
  const lang = document.documentElement.lang || 'en';
  window.location.href = `/api/reports/export/pdf?lang=${encodeURIComponent(lang)}`;
  setTimeout(loadExports, 1200);
});
document.getElementById('rep-print-btn')?.addEventListener('click', () => {
  const lang = document.documentElement.lang || 'en';
  window.open(`/reports/print?lang=${encodeURIComponent(lang)}`, '_blank', 'noopener');
});

loadCollections();
loadReports();
loadExports();
