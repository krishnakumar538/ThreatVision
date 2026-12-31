import { apiFetch, esc, renderError, safeUrl, toast } from './core.js';

let currentConvId = null;
let lastAssistantText = '';

function appendMessage(role, contentHtml, citations = [], provider = '') {
  const box = document.getElementById('ai-messages');
  const empty = box.querySelector('.tv-empty');
  if (empty) empty.remove();
  const div = document.createElement('div');
  div.className = `tv-msg tv-msg-${role}`;
  if (role === 'user') {
    div.textContent = contentHtml;
  } else {
    const cits = (citations || []).map(c =>
      `<div>[${c.index}] ${esc(c.source_name)} — ${c.source_url ? `<a href="${safeUrl(c.source_url)}" target="_blank" rel="noopener noreferrer">${esc(c.title)}</a>` : esc(c.title)}</div>`
    ).join('');
    div.innerHTML = `${contentHtml}${cits ? `<div class="tv-muted" style="margin-top:8px;font-size:11.5px;border-top:1px solid var(--tv-border);padding-top:6px">${cits}</div>` : ''}${provider ? `<div class="tv-muted" style="font-size:10.5px;margin-top:4px">${esc(provider)}</div>` : ''}`;
  }
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

async function loadConversations() {
  const listEl = document.getElementById('ai-conv-list');
  try {
    const data = await apiFetch('/api/ai/conversations');
    document.getElementById('ai-rag-count').textContent = `RAG index: ${data.rag_indexed_documents || 0} verified doc(s)`;
    const modeEl = document.getElementById('ai-mode-label');
    if (modeEl) modeEl.textContent = `Mode: ${data.ai_mode || 'local_grounded'}`;
    const reBtn = document.getElementById('ai-reindex-btn');
    if (reBtn) reBtn.hidden = !data.can_reindex;
    if (!data.conversations.length) {
      listEl.innerHTML = '<div class="tv-muted" style="font-size:12px">No saved conversations yet.</div>';
      return;
    }
    listEl.innerHTML = data.conversations.map(c => `
      <div class="tv-row" style="gap:4px;flex-wrap:nowrap">
        <button class="tv-btn tv-btn-sm" data-open="${esc(c.conversation_id)}" style="flex:1;justify-content:flex-start;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.preview)}</button>
        <button class="tv-btn tv-btn-sm tv-btn-ghost" data-del="${esc(c.conversation_id)}" title="Delete">✕</button>
      </div>
    `).join('');
    listEl.querySelectorAll('[data-open]').forEach(b => b.addEventListener('click', () => openConversation(b.dataset.open)));
    listEl.querySelectorAll('[data-del]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch(`/api/ai/conversations/${encodeURIComponent(b.dataset.del)}`, { method: 'DELETE' });
      if (currentConvId === b.dataset.del) { currentConvId = null; document.getElementById('ai-messages').innerHTML = ''; }
      loadConversations();
    }));
  } catch (err) {
    renderError(listEl, err.message, loadConversations);
  }
}

async function openConversation(cid) {
  currentConvId = cid;
  const box = document.getElementById('ai-messages');
  try {
    const data = await apiFetch(`/api/ai/conversations/${encodeURIComponent(cid)}`);
    box.innerHTML = '';
    (data.messages || []).forEach(m => {
      if (m.role === 'user') {
        appendMessage('user', m.content);
      } else {
        const html = `<div class="tv-ai-section" style="margin-bottom:8px"><h4>Sourced facts</h4><div style="white-space:pre-wrap">${esc(m.sourced_facts || m.content)}</div></div>` +
          `<div class="tv-ai-section" style="margin-bottom:0"><h4>AI explanation</h4><div style="white-space:pre-wrap">${esc(m.ai_explanation || '')}</div></div>`;
        lastAssistantText = m.content;
        appendMessage('assistant', html, m.citations, m.provider);
      }
    });
  } catch (err) { toast(err.message); }
}

document.getElementById('ai-chat-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = document.getElementById('ai-input');
  const btn = document.getElementById('ai-send-btn');
  const msg = input.value.trim();
  if (!msg) return;
  appendMessage('user', msg);
  input.value = '';
  btn.disabled = true; btn.textContent = 'Thinking...';
  try {
    const res = await apiFetch('/api/ai/chat', {
      method: 'POST',
      body: {
        message: msg,
        conversation_id: currentConvId,
        module_context: document.getElementById('ai-module-ctx').value,
        language: document.getElementById('ai-lang').value || null,
      },
    });
    currentConvId = res.conversation_id;
    lastAssistantText = res.is_greeting
      ? (res.ai_explanation_raw || res.ai_explanation)
      : `Sourced facts:\n${res.sourced_facts_raw}\n\nAI explanation:\n${res.ai_explanation_raw}`;
    const html = res.is_greeting
      ? `<div style="white-space:pre-wrap">${res.ai_explanation}</div>`
      : `<div class="tv-ai-section" style="margin-bottom:8px"><h4>Sourced facts</h4><div style="white-space:pre-wrap">${res.sourced_facts}</div></div>` +
        `<div class="tv-ai-section" style="margin-bottom:0"><h4>AI explanation (generated interpretation)</h4><div style="white-space:pre-wrap">${res.ai_explanation}</div></div>`;
    appendMessage('assistant', html, res.is_greeting ? [] : res.citations, `${res.provider} · ${res.language_name}`);
    loadConversations();
  } catch (err) {
    appendMessage('assistant', `<span style="color:var(--tv-sev-critical)">Error: ${esc(err.message)}</span>`);
  } finally {
    btn.disabled = false; btn.textContent = 'Send';
  }
});

document.getElementById('ai-new-btn').addEventListener('click', () => {
  currentConvId = null;
  document.getElementById('ai-messages').innerHTML = '<div class="tv-empty">Started a new conversation.</div>';
});
document.getElementById('ai-clear-btn').addEventListener('click', () => {
  document.getElementById('ai-messages').innerHTML = '<div class="tv-empty">View cleared (history remains saved in sidebar).</div>';
});
document.getElementById('ai-copy-btn').addEventListener('click', async () => {
  if (!lastAssistantText) return toast('No response to copy.');
  await navigator.clipboard.writeText(lastAssistantText);
  toast('Response copied.');
});
document.getElementById('ai-delete-all-btn').addEventListener('click', async () => {
  await apiFetch('/api/ai/conversations', { method: 'DELETE' });
  currentConvId = null;
  document.getElementById('ai-messages').innerHTML = '<div class="tv-empty">Conversation history deleted.</div>';
  loadConversations();
});

document.getElementById('ai-reindex-btn')?.addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true; btn.textContent = 'Indexing...';
  try {
    const r = await apiFetch('/api/ai/reindex', { method: 'POST' });
    toast(`Indexed ${r.indexed_documents || 0} verified document(s).`);
    loadConversations();
  } catch (err) { toast(err.message); } finally { btn.disabled = false; btn.textContent = '↻ Index Verified Feeds'; }
});

document.querySelectorAll('[data-prompt]').forEach(btn => {
  btn.addEventListener('click', () => {
    const input = document.getElementById('ai-input');
    input.value = btn.dataset.prompt || '';
    document.getElementById('ai-chat-form').requestSubmit();
  });
});

// Tabs
document.querySelectorAll('.tv-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tv-tab').forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    const isChat = tab.dataset.tab === 'chat';
    document.getElementById('tab-chat').hidden = !isChat;
    document.getElementById('tab-report').hidden = isChat;
  });
});

// Report analysis
document.getElementById('ai-report-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = document.getElementById('ai-report-btn');
  const out = document.getElementById('ai-report-result');
  const fileEl = document.getElementById('ai-report-file');
  const textVal = document.getElementById('ai-report-text').value.trim();
  btn.disabled = true; btn.textContent = 'Analyzing...';
  try {
    let data;
    if (fileEl.files && fileEl.files.length > 0) {
      const fd = new FormData();
      fd.append('file', fileEl.files[0]);
      data = await apiFetch('/api/ai/analyze-report', { method: 'POST', body: fd });
    } else {
      data = await apiFetch('/api/ai/analyze-report', { method: 'POST', body: { text: textVal } });
    }
    const i = data.iocs || {};
    out.innerHTML = `
      <div class="tv-row" style="margin-bottom:10px">
        <span class="tv-chip">File: ${esc(data.filename)}</span>
        <span class="tv-chip">PII Redacted: ${esc(data.pii_redacted_count)}</span>
      </div>
      <div class="tv-ai-section"><h4>Sourced facts</h4><div style="white-space:pre-wrap">${data.sourced_facts}</div></div>
      <div class="tv-ai-section"><h4>AI explanation</h4><div style="white-space:pre-wrap">${data.ai_explanation}</div></div>
      <div class="tv-ai-section"><h4>Extracted Indicators (Defanged — never contacted)</h4>
        <div class="tv-mono" style="font-size:12px">
          <div><strong>CVEs:</strong> ${esc((i.cves || []).join(', ') || 'None')}</div>
          <div><strong>IPv4:</strong> ${esc((i.ipv4 || []).join(', ') || 'None')}</div>
          <div><strong>Domains:</strong> ${esc((i.domains || []).join(', ') || 'None')}</div>
          <div><strong>SHA-256:</strong> ${esc((i.sha256 || []).join(', ') || 'None')}</div>
        </div>
      </div>
    `;
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Analyze Report Defensively';
  }
});

loadConversations();
