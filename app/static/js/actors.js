import { apiFetch, badgeSource, esc, openAiExplainModal, renderError, safeUrl, saveReport } from './core.js';

async function loadActors() {
  const q = document.getElementById('act-q').value.trim();
  const sector = document.getElementById('act-sector').value;
  const grid = document.getElementById('act-grid');
  grid.innerHTML = '<div class="tv-card tv-skeleton" style="height:180px"></div>';
  try {
    const data = await apiFetch(`/api/actors?q=${encodeURIComponent(q)}&sector=${encodeURIComponent(sector)}`);
    if (!data.items.length) {
      grid.innerHTML = '<div class="tv-card tv-empty">No threat actor profiles matched your filters.</div>';
      return;
    }
    grid.innerHTML = data.items.map(a => `
      <div class="tv-card tv-stack" style="gap:10px">
        <div class="tv-row" style="justify-content:space-between">
          <div>
            <h3 style="margin:0;font-size:16px">${esc(a.name)} ${a.mitre_id ? `<span class="tv-chip tv-mono">${esc(a.mitre_id)}</span>` : ''}</h3>
            <div class="tv-muted" style="font-size:11.5px">Aliases: ${esc((a.aliases || []).join(', ') || 'None listed')}</div>
          </div>
          ${badgeSource(a.is_demo, 'MITRE ATT&CK')}
        </div>
        <p style="margin:0;font-size:13px">${esc(a.description)}</p>
        <div class="tv-row"><strong style="font-size:12px">Motivations:</strong> ${(a.motivations || []).map(m => `<span class="tv-chip">${esc(m)}</span>`).join('')}</div>
        <div class="tv-row"><strong style="font-size:12px">Sectors:</strong> ${(a.target_sectors || []).map(s => `<span class="tv-chip">${esc(s)}</span>`).join('')}</div>
        <div class="tv-row"><strong style="font-size:12px">Associated malware:</strong> ${(a.associated_malware || []).map(m => `<span class="tv-chip">${esc(m)}</span>`).join('') || '<span class="tv-muted">—</span>'}</div>
        <div class="tv-row">
          <button class="tv-btn tv-btn-ai tv-btn-sm" data-ai="${a.id}" data-title="${esc(a.name)}">✦ Explain with AI</button>
          <button class="tv-btn tv-btn-sm" data-save="${a.id}">Save Report</button>
          ${(a.official_sources || [])[0]?.url ? `<a class="tv-btn tv-btn-sm tv-btn-ghost" href="${safeUrl(a.official_sources[0].url)}" target="_blank" rel="noopener noreferrer">Official Profile ↗</a>` : ''}
        </div>
      </div>
    `).join('');
    grid.querySelectorAll('[data-ai]').forEach(b => b.addEventListener('click', () => openAiExplainModal('actors', b.dataset.ai, b.dataset.title)));
    grid.querySelectorAll('[data-save]').forEach(b => b.addEventListener('click', () => saveReport('actor', b.dataset.save, b)));
  } catch (err) {
    renderError(grid, err.message, loadActors);
  }
}

document.getElementById('act-search-btn').addEventListener('click', loadActors);
document.getElementById('act-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadActors(); });
loadActors();
