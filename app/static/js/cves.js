import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, openAiExplainModal, renderError, safeUrl, saveReport, toast } from './core.js';

let cvePage = 1;

async function loadCves(p = 1) {
  cvePage = p;
  const q = document.getElementById('cve-q').value.trim();
  const sev = document.getElementById('cve-sev').value;
  const kev = document.getElementById('cve-kev').checked;
  const tbl = document.getElementById('cve-table');
  tbl.innerHTML = '<div class="tv-skeleton" style="height:180px"></div>';
  try {
    const data = await apiFetch(`/api/cves?page=${cvePage}&per_page=15&q=${encodeURIComponent(q)}&severity=${encodeURIComponent(sev)}&kev=${kev}`);
    if (!data.items.length) {
      tbl.innerHTML = '<div class="tv-empty">No CVEs matched your filters. Click "Sync NVD & KEV" to pull live records.</div>';
      document.getElementById('cve-pager').innerHTML = '';
      return;
    }
    tbl.innerHTML = `
      <table class="tv-table">
        <thead><tr><th>CVE ID</th><th>Severity / CVSS</th><th>Description</th><th>Status</th><th>Published</th><th>Actions</th></tr></thead>
        <tbody>
          ${data.items.map(c => `
            <tr>
              <td class="tv-mono" style="white-space:nowrap">
                <strong>${esc(c.cve_id)}</strong><br>
                ${c.source_url ? `<a href="${safeUrl(c.source_url)}" target="_blank" rel="noopener noreferrer" style="font-size:11px">NVD ↗</a>` : ''}
              </td>
              <td>${badgeSeverity(c.severity)}<div class="tv-muted" style="font-size:11.5px;margin-top:3px">CVSS ${c.cvss_score != null ? esc(c.cvss_score) : 'N/A'}</div></td>
              <td>
                <div style="font-weight:600">${esc(c.title || c.cve_id)}</div>
                <div class="tv-muted" style="font-size:12px">${esc((c.description || '').slice(0, 190))}${(c.description || '').length > 190 ? '…' : ''}</div>
              </td>
              <td>
                ${c.is_kev ? '<span class="tv-badge tv-badge-kev">KEV</span>' : ''}
                ${badgeSource(c.is_demo, c.source_name)}
              </td>
              <td class="tv-muted" style="white-space:nowrap">${fmtDate(c.published_at)}</td>
              <td style="white-space:nowrap">
                <button class="tv-btn tv-btn-ai tv-btn-sm" data-ai="${c.id}" data-title="${esc(c.cve_id)}">✦ AI</button>
                <button class="tv-btn tv-btn-sm" data-save="${c.id}">Save</button>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    tbl.querySelectorAll('[data-ai]').forEach(b => b.addEventListener('click', () => openAiExplainModal('cves', b.dataset.ai, b.dataset.title)));
    tbl.querySelectorAll('[data-save]').forEach(b => b.addEventListener('click', () => saveReport('cve', b.dataset.save, b)));
    document.getElementById('cve-pager').innerHTML = `
      <span class="tv-muted">Page ${data.page} of ${Math.max(1, data.pages)} (${data.total} CVEs)</span>
      <div class="tv-row">
        <button class="tv-btn tv-btn-sm" id="cve-prev" ${data.page <= 1 ? 'disabled' : ''}>Prev</button>
        <button class="tv-btn tv-btn-sm" id="cve-next" ${data.page >= data.pages ? 'disabled' : ''}>Next</button>
      </div>`;
    document.getElementById('cve-prev')?.addEventListener('click', () => loadCves(cvePage - 1));
    document.getElementById('cve-next')?.addEventListener('click', () => loadCves(cvePage + 1));
  } catch (err) {
    renderError(tbl, err.message, () => loadCves(cvePage));
  }
}

async function loadAdvisories() {
  const q = document.getElementById('adv-q').value.trim();
  const src = document.getElementById('adv-src').value;
  const el = document.getElementById('adv-list');
  el.innerHTML = '<div class="tv-card tv-skeleton" style="height:100px"></div>';
  try {
    const data = await apiFetch(`/api/advisories?q=${encodeURIComponent(q)}&source=${encodeURIComponent(src)}`);
    if (!data.items.length) {
      el.innerHTML = '<div class="tv-card tv-empty">No advisories matched your filters.</div>';
      return;
    }
    el.innerHTML = data.items.map(a => `
      <div class="tv-card tv-stack" style="gap:8px">
        <div class="tv-row" style="justify-content:space-between">
          <div>
            <span class="tv-mono tv-muted" style="font-size:11.5px">${esc(a.advisory_id)}</span>
            <h3 style="margin:2px 0 0;font-size:15.5px">${esc(a.title)}</h3>
          </div>
          <div class="tv-row">${badgeSeverity(a.severity)} ${badgeSource(a.is_demo, a.source_name)}</div>
        </div>
        <p style="margin:0" class="tv-muted">${esc(a.summary)}</p>
        ${a.recommendations ? `<div style="font-size:12.5px"><strong>Remediation:</strong> ${esc(a.recommendations)}</div>` : ''}
        <div class="tv-row">
          <button class="tv-btn tv-btn-ai tv-btn-sm" data-ai="${a.id}" data-title="${esc(a.advisory_id)}">✦ Explain with AI</button>
          <button class="tv-btn tv-btn-sm" data-save="${a.id}">Save Report</button>
          <a class="tv-btn tv-btn-sm tv-btn-ghost" href="${safeUrl(a.source_url)}" target="_blank" rel="noopener noreferrer">Official Advisory ↗</a>
        </div>
      </div>
    `).join('');
    el.querySelectorAll('[data-ai]').forEach(b => b.addEventListener('click', () => openAiExplainModal('advisories', b.dataset.ai, b.dataset.title)));
    el.querySelectorAll('[data-save]').forEach(b => b.addEventListener('click', () => saveReport('advisory', b.dataset.save, b)));
  } catch (err) {
    renderError(el, err.message, loadAdvisories);
  }
}

document.querySelectorAll('.tv-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tv-tab').forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    const isCve = tab.dataset.tab === 'cves';
    document.getElementById('tab-cves').hidden = !isCve;
    document.getElementById('tab-advisories').hidden = isCve;
    if (!isCve) loadAdvisories();
  });
});

document.getElementById('cve-search-btn').addEventListener('click', () => loadCves(1));
document.getElementById('adv-search-btn').addEventListener('click', loadAdvisories);
document.getElementById('cve-refresh-btn').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true; btn.textContent = 'Syncing...';
  try {
    const res = await apiFetch('/api/cves/refresh', { method: 'POST' });
    toast(`NVD: ${res.nvd.status} | KEV: ${res.kev.status}`);
    await loadCves(1);
  } catch (err) { toast(err.message); } finally { btn.disabled = false; btn.textContent = '↻ Sync NVD & KEV'; }
});
const initParams = new URLSearchParams(window.location.search);
const initTab = initParams.get('tab');
const initQ = initParams.get('q');
if (initTab === 'advisories') {
  document.querySelectorAll('.tv-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === 'advisories'));
  document.getElementById('tab-cves').hidden = true;
  document.getElementById('tab-advisories').hidden = false;
  if (initQ) document.getElementById('adv-q').value = initQ;
  loadAdvisories();
} else {
  if (initQ) document.getElementById('cve-q').value = initQ;
  loadCves(1);
}
