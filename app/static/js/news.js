import { apiFetch, badgeSeverity, badgeSource, esc, fmtDate, openAiExplainModal, renderError, safeUrl, saveReport, toast } from './core.js';

let page = 1;

async function loadNews(p = 1) {
  page = p;
  const q = document.getElementById('news-q').value.trim();
  const country = (document.getElementById('news-country')?.value || '').trim();
  const cat = document.getElementById('news-cat').value;
  const sev = document.getElementById('news-sev').value;
  const src = document.getElementById('news-src').value;
  const listEl = document.getElementById('news-list');
  listEl.innerHTML = '<div class="tv-card tv-skeleton" style="height:100px"></div><div class="tv-card tv-skeleton" style="height:100px"></div>';
  try {
    const lang = document.documentElement.lang || 'en';
    const data = await apiFetch(`/api/news?page=${page}&per_page=10&lang=${encodeURIComponent(lang)}&q=${encodeURIComponent(q)}&country=${encodeURIComponent(country)}&category=${encodeURIComponent(cat)}&severity=${encodeURIComponent(sev)}&source=${encodeURIComponent(src)}`);
    const cList = document.getElementById('news-country-list');
    if (cList && !cList.options.length && data.countries) {
      cList.innerHTML = data.countries.map(c => `<option value="${esc(c.name)}">${esc(c.code)}</option>`).join('');
    }
    document.getElementById('news-updated').textContent = data.last_updated ? `Last sync: ${fmtDate(data.last_updated)}` : 'Sync pending';
    const srcSel = document.getElementById('news-src');
    if (srcSel.options.length <= 1 && data.sources) {
      data.sources.forEach(s => {
        const opt = document.createElement('option');
        opt.value = s; opt.textContent = s;
        srcSel.appendChild(opt);
      });
    }
    if (!data.items.length) {
      listEl.innerHTML = '<div class="tv-card tv-empty">No news articles matched your filters. Click "Sync RSS" to pull trusted feeds.</div>';
      document.getElementById('news-pager').innerHTML = '';
      return;
    }
    listEl.innerHTML = data.items.map(it => `
      <article class="tv-card">
        <div class="tv-row" style="margin-bottom:6px">
          ${badgeSeverity(it.severity)}
          <span class="tv-chip">${esc(it.category)}</span>
          ${it.translated_to ? `<span class="tv-chip">Translated (${esc(it.translated_to.toUpperCase())})</span>` : ''}
          ${badgeSource(it.is_demo, it.source_name)}
          <span class="tv-spacer"></span>
          <span class="tv-muted" style="font-size:11.5px">${fmtDate(it.published_at)}</span>
        </div>
        <h3 style="margin:0 0 6px;font-size:15.5px">
          <a href="${safeUrl(it.url)}" target="_blank" rel="noopener noreferrer">${esc(it.title)}</a>
        </h3>
        <p class="tv-muted" style="margin:0 0 12px">${esc(it.summary || 'No summary provided by feed.')}</p>
        <div class="tv-row">
          <button class="tv-btn tv-btn-ai tv-btn-sm" data-ai="${it.id}" data-title="${esc(it.title)}">✦ Explain with AI</button>
          <button class="tv-btn tv-btn-sm" data-save="${it.id}">Save Report</button>
          <button class="tv-btn tv-btn-sm" data-share="${safeUrl(it.url)}" data-title="${esc(it.title)}">Share</button>
          <a class="tv-btn tv-btn-sm tv-btn-ghost" href="${safeUrl(it.url)}" target="_blank" rel="noopener noreferrer">Original Source ↗</a>
        </div>
      </article>
    `).join('');

    listEl.querySelectorAll('[data-ai]').forEach(b => b.addEventListener('click', () => openAiExplainModal('news', b.dataset.ai, b.dataset.title)));
    listEl.querySelectorAll('[data-save]').forEach(b => b.addEventListener('click', () => saveReport('news', b.dataset.save, b)));
    listEl.querySelectorAll('[data-share]').forEach(b => b.addEventListener('click', async () => {
      if (navigator.share) {
        try { await navigator.share({ title: b.dataset.title, url: b.dataset.share }); return; } catch (_) {}
      }
      try { await navigator.clipboard.writeText(b.dataset.share); toast('Link copied to clipboard.'); } catch (_) { toast(b.dataset.share); }
    }));

    document.getElementById('news-pager').innerHTML = `
      <span class="tv-muted">Showing page ${data.page} of ${Math.max(1, data.pages)} (${data.total} articles)</span>
      <div class="tv-row">
        <button class="tv-btn tv-btn-sm" id="pg-prev" ${data.page <= 1 ? 'disabled' : ''}>Prev</button>
        <button class="tv-btn tv-btn-sm" id="pg-next" ${data.page >= data.pages ? 'disabled' : ''}>Next</button>
      </div>`;
    document.getElementById('pg-prev')?.addEventListener('click', () => loadNews(page - 1));
    document.getElementById('pg-next')?.addEventListener('click', () => loadNews(page + 1));
  } catch (err) {
    renderError(listEl, err.message, () => loadNews(page));
  }
}

document.getElementById('news-search-btn').addEventListener('click', () => loadNews(1));
document.getElementById('news-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadNews(1); });
document.getElementById('news-country')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') loadNews(1); });
document.getElementById('news-refresh-btn').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true; btn.textContent = 'Syncing...';
  try {
    const r = await apiFetch('/api/news/refresh', { method: 'POST' });
    toast(`RSS sync finished (${r.total_inserted || 0} new articles).`);
    await loadNews(1);
  } catch (err) { toast(err.message); } finally { btn.disabled = false; btn.textContent = '↻ Sync RSS'; }
});
window.addEventListener('tv:new_article', () => loadNews(1));
// Auto-refresh live news every 1 hour while the page stays open
setInterval(() => loadNews(1), 60 * 60 * 1000);
const initNewsParams = new URLSearchParams(window.location.search);
const initialNewsQ = initNewsParams.get('q');
const initialNewsCountry = initNewsParams.get('country');
if (initialNewsQ) {
  document.getElementById('news-q').value = initialNewsQ;
}
if (initialNewsCountry && document.getElementById('news-country')) {
  document.getElementById('news-country').value = initialNewsCountry;
}
loadNews(1);
