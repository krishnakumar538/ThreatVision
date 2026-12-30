import { apiFetch, badgeSeverity, esc, fmtDate, openAiExplainModal, renderError, toast } from './core.js';

function renderResult(rec) {
  const el = document.getElementById('ph-result');
  el.hidden = false;
  const inds = (rec.indicators || []).map(i => `
    <div class="tv-row" style="padding:6px 0;border-bottom:1px solid var(--tv-border)">
      ${badgeSeverity(i.severity)}
      <strong>${esc(i.code)}</strong>
      <span class="tv-muted">${esc(i.detail)}</span>
    </div>
  `).join('') || '<p class="tv-muted">No heuristic string indicators triggered.</p>';

  const reps = (rec.reputation_results || []).map(r => `
    <tr>
      <td><strong>${esc(r.source)}</strong></td>
      <td><span class="tv-chip">${esc(r.status)}</span></td>
      <td>${esc(r.verdict)}</td>
    </tr>
  `).join('');

  el.innerHTML = `
    <div class="tv-card-header">
      <div>
        <h2 class="tv-card-title">Inspection Result</h2>
        <div class="tv-mono tv-muted" style="margin-top:4px;word-break:break-all">${esc(rec.target_display)}</div>
      </div>
      <div class="tv-row">
        ${badgeSeverity(rec.risk_level)}
        <span class="tv-chip">Heuristic score: ${esc(rec.heuristic_score)}/100</span>
        <button class="tv-btn tv-btn-ai tv-btn-sm" id="ph-ai-btn">✦ Explain with AI</button>
      </div>
    </div>
    <h3 style="font-size:13px;margin:0 0 8px">String-Only Indicators (URL never visited)</h3>
    <div style="margin-bottom:14px">${inds}</div>
    <h3 style="font-size:13px;margin:0 0 8px">External Reputation Sources (Verbatim)</h3>
    <div class="tv-table-wrap" style="margin-bottom:12px">
      <table class="tv-table"><thead><tr><th>Source</th><th>Status</th><th>Reported Verdict</th></tr></thead><tbody>${reps}</tbody></table>
    </div>
    <div class="tv-ai-section" style="margin:0">
      <h4>Safety Guidance</h4>
      <div>${esc(rec.safety_guidance)}</div>
    </div>
  `;
  document.getElementById('ph-ai-btn').addEventListener('click', () => openAiExplainModal('phishing', rec.id, rec.target_display));
}

async function loadHistory() {
  const el = document.getElementById('ph-history');
  try {
    const data = await apiFetch('/api/phishing/history');
    if (!data.items.length) {
      el.innerHTML = '<div class="tv-empty">No phishing checks run yet.</div>';
      return;
    }
    el.innerHTML = `
      <table class="tv-table">
        <thead><tr><th>Type</th><th>Defanged Target</th><th>Score</th><th>Risk</th><th>Checked</th><th>Actions</th></tr></thead>
        <tbody>
          ${data.items.map(r => `
            <tr>
              <td><span class="tv-chip">${esc(r.input_type)}</span></td>
              <td class="tv-mono" style="max-width:340px;word-break:break-all">${esc(r.target_display)}</td>
              <td>${esc(r.heuristic_score)}/100</td>
              <td>${badgeSeverity(r.risk_level)}</td>
              <td class="tv-muted">${fmtDate(r.created_at)}</td>
              <td><button class="tv-btn tv-btn-sm" data-del="${r.id}">Delete</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    el.querySelectorAll('[data-del]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch(`/api/phishing/history/${b.dataset.del}`, { method: 'DELETE' });
      toast('History entry deleted.');
      loadHistory();
    }));
  } catch (err) {
    renderError(el, err.message, loadHistory);
  }
}

document.getElementById('ph-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = document.getElementById('ph-submit');
  btn.disabled = true; btn.textContent = 'Analyzing...';
  try {
    const rec = await apiFetch('/api/phishing/check', {
      method: 'POST',
      body: {
        input_type: document.getElementById('ph-type').value,
        content: document.getElementById('ph-content').value.trim(),
      },
    });
    renderResult(rec);
    await loadHistory();
  } catch (err) {
    toast(err.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Run Defensive Check';
  }
});

loadHistory();
