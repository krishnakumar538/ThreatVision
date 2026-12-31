/* ThreatVision Shared Frontend Utilities (API, CSRF, escaping, AI modal, i18n, Socket.IO, mobile nav) */

export function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}

export function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function fmtDate(iso) {
  if (!iso) return 'N/A';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function badgeSeverity(sev) {
  const s = String(sev || 'info').toLowerCase();
  const valid = ['critical', 'high', 'medium', 'low', 'info'];
  const cls = valid.includes(s) ? s : 'info';
  return `<span class="tv-badge tv-badge-${cls}">${esc(cls)}</span>`;
}

export function badgeSource(isDemo, sourceName) {
  if (isDemo) {
    return `<span class="tv-badge tv-badge-demo" title="Seeded demo record — excluded from AI factual answers">Demo data</span>`;
  }
  return `<span class="tv-badge tv-badge-verified" title="Verified source: ${esc(sourceName || 'Official')}">${esc(sourceName || 'Verified')}</span>`;
}

export function safeUrl(url) {
  if (!url) return '#';
  try {
    const u = new URL(url, window.location.origin);
    if (u.protocol === 'http:' || u.protocol === 'https:') return u.href;
  } catch (_) {}
  return '#';
}

export function toast(message) {
  let wrap = document.getElementById('tv-toast-wrap');
  if (!wrap) {
    wrap = document.createElement('div');
    wrap.id = 'tv-toast-wrap';
    wrap.className = 'tv-toast-wrap';
    document.body.appendChild(wrap);
  }
  const el = document.createElement('div');
  el.className = 'tv-toast';
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

export async function apiFetch(url, options = {}) {
  const opts = { ...options };
  const headers = { ...(opts.headers || {}) };
  if (opts.method && !['GET', 'HEAD'].includes(opts.method.toUpperCase())) {
    headers['X-CSRFToken'] = getCsrfToken();
  }
  if (opts.body && !(opts.body instanceof FormData) && typeof opts.body !== 'string') {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  opts.headers = headers;
  opts.credentials = 'same-origin';

  const res = await fetch(url, opts);
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  if (!res.ok) {
    const errMsg = (data && data.error) ? data.error : `Request failed (HTTP ${res.status})`;
    const err = new Error(errMsg);
    err.status = res.status;
    throw err;
  }
  return data;
}

export function renderError(container, message, onRetry) {
  if (!container) return;
  container.innerHTML = `<div class="tv-error-box"><span>${esc(message)}</span><button type="button" class="tv-btn tv-btn-sm" data-retry>Retry</button></div>`;
  const btn = container.querySelector('[data-retry]');
  if (btn && onRetry) btn.addEventListener('click', onRetry);
}

export async function saveReport(itemType, itemId, btn) {
  try {
    if (btn) btn.disabled = true;
    await apiFetch('/api/reports', { method: 'POST', body: { item_type: itemType, item_id: Number(itemId) } });
    toast('Saved to Reports.');
  } catch (err) {
    toast(err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

export async function openAiExplainModal(moduleName, recordId, title = 'Intelligence Record') {
  const modal = document.getElementById('tv-ai-modal');
  const body = document.getElementById('tv-ai-modal-body');
  const heading = document.getElementById('tv-ai-modal-title');
  if (!modal || !body) return;
  heading.textContent = `AI Explanation — ${title}`;
  body.innerHTML = '<div class="tv-skeleton" style="height:80px;margin-bottom:10px"></div><div class="tv-skeleton" style="height:60px"></div>';
  modal.classList.add('open');
  try {
    const data = await apiFetch('/api/ai/explain', {
      method: 'POST',
      body: { module: moduleName, record_id: Number(recordId) },
    });
    const cits = (data.citations || []).map(c =>
      `<li>[${c.index}] ${esc(c.source_name)} — ${c.source_url ? `<a href="${safeUrl(c.source_url)}" target="_blank" rel="noopener noreferrer">${esc(c.title)}</a>` : esc(c.title)}</li>`
    ).join('');
    body.innerHTML = `
      <div class="tv-row" style="margin-bottom:10px">
        <span class="tv-chip">Provider: ${esc(data.provider)}</span>
        <span class="tv-chip">Language: ${esc(data.language_name || data.language)}</span>
        ${data.is_demo_record ? '<span class="tv-badge tv-badge-demo">Demo record</span>' : ''}
      </div>
      <div class="tv-ai-section">
        <h4>Sourced facts</h4>
        <div style="white-space:pre-wrap">${data.sourced_facts}</div>
      </div>
      <div class="tv-ai-section">
        <h4>AI explanation (generated interpretation)</h4>
        <div style="white-space:pre-wrap">${data.ai_explanation}</div>
      </div>
      ${cits ? `<div class="tv-muted"><strong>Citations:</strong><ul style="margin:6px 0 0;padding-left:18px">${cits}</ul></div>` : ''}
      ${data.provider_note ? `<div class="tv-muted" style="margin-top:8px"><em>Note: ${esc(data.provider_note)}</em></div>` : ''}
    `;
  } catch (err) {
    renderError(body, err.message, () => openAiExplainModal(moduleName, recordId, title));
  }
}

export function initShell() {
  // Mobile sidebar drawer (topbar hamburger + mobile bottom nav "Menu" button)
  const toggle = document.getElementById('tv-mobile-toggle');
  const bottomMore = document.getElementById('tv-bottom-more');
  const sidebar = document.getElementById('tv-sidebar');
  const backdrop = document.getElementById('tv-sidebar-backdrop');
  const openDrawer = () => {
    sidebar?.classList.toggle('open');
    backdrop?.classList.toggle('open');
  };
  const closeDrawer = () => {
    sidebar?.classList.remove('open');
    backdrop?.classList.remove('open');
  };
  if (sidebar && backdrop) {
    toggle?.addEventListener('click', openDrawer);
    bottomMore?.addEventListener('click', openDrawer);
    backdrop.addEventListener('click', closeDrawer);
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeDrawer();
        const mini = document.getElementById('tv-mini-chat');
        if (mini && !mini.hidden) mini.hidden = true;
      }
    });
  }

  // Modal close
  const modal = document.getElementById('tv-ai-modal');
  const closeBtn = document.getElementById('tv-ai-modal-close');
  if (modal && closeBtn) {
    closeBtn.addEventListener('click', () => modal.classList.remove('open'));
    modal.addEventListener('click', (e) => { if (e.target === modal) modal.classList.remove('open'); });
  }

  // Topbar quick language switcher
  const langSel = document.getElementById('tv-lang-select');
  if (langSel) {
    langSel.addEventListener('change', async () => {
      const code = langSel.value;
      try {
        await apiFetch('/api/settings/preferences', { method: 'PATCH', body: { language: code } });
      } catch (_) {}
      const url = new URL(window.location.href);
      url.searchParams.set('lang', code);
      window.location.href = url.toString();
    });
  }

  // Topbar global search (Ctrl + K)
  const gForm = document.getElementById('tv-global-search-form');
  const gInput = document.getElementById('tv-global-search-input');
  if (gForm && gInput) {
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        gInput.focus();
        gInput.select();
      }
    });
    const knownCountries = [
      'india', 'united states', 'usa', 'us', 'united kingdom', 'uk', 'germany', 'france',
      'canada', 'australia', 'japan', 'south korea', 'china', 'russia', 'brazil',
      'netherlands', 'singapore', 'united arab emirates', 'uae', 'israel', 'ukraine',
      'italy', 'spain', 'sweden', 'switzerland', 'poland', 'south africa', 'mexico',
      'indonesia', 'saudi arabia', 'european union',
    ];
    gForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const q = gInput.value.trim();
      if (!q) return;
      if (/^CVE-\d{4}-\d{4,}$/i.test(q)) {
        window.location.href = `/cves?q=${encodeURIComponent(q.toUpperCase())}`;
      } else if (knownCountries.includes(q.toLowerCase())) {
        window.location.href = `/news?country=${encodeURIComponent(q)}`;
      } else {
        window.location.href = `/news?q=${encodeURIComponent(q)}`;
      }
    });
  }

  // Topbar bright / dark mode toggle
  const themeBtn = document.getElementById('tv-theme-toggle');
  const themeIcon = document.getElementById('tv-theme-icon');
  if (themeBtn) {
    themeBtn.addEventListener('click', async () => {
      const cur = document.documentElement.getAttribute('data-theme') || 'light';
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      if (themeIcon) themeIcon.textContent = next === 'dark' ? '☀' : '☾';
      window.dispatchEvent(new CustomEvent('tv:theme_change', { detail: { theme: next } }));
      toast(next === 'dark' ? 'Dark SOC mode enabled.' : 'Bright mode enabled.');
      try {
        await apiFetch('/api/settings/preferences', { method: 'PATCH', body: { theme: next } });
      } catch (_) {}
    });
  }

function updateNotifBadges(count) {
  const n = Math.max(0, Number(count) || 0);
  const label = n > 99 ? '99+' : String(n);
  ['tv-notif-badge', 'tv-topbar-notif-badge'].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (n > 0) {
      el.textContent = label;
      el.hidden = false;
    } else {
      el.hidden = true;
    }
  });
}

function initEmailOtpBanner() {
  const sendBtn = document.getElementById('tv-otp-send-btn');
  const panel = document.getElementById('tv-otp-panel');
  const form = document.getElementById('tv-otp-form');
  const input = document.getElementById('tv-otp-input');
  const status = document.getElementById('tv-otp-status');
  const verifyBtn = document.getElementById('tv-otp-verify-btn');
  const banner = document.getElementById('tv-verify-banner');
  if (!sendBtn || !panel || !form) return;

  const inlineBtn = document.getElementById('tv-otp-send-inline-btn');
  if (inlineBtn) {
    inlineBtn.addEventListener('click', () => sendBtn.click());
  }

  sendBtn.addEventListener('click', async () => {
    sendBtn.disabled = true;
    const prevText = sendBtn.textContent;
    sendBtn.textContent = 'Sending...';
    try {
      const res = await apiFetch('/auth/otp/send', { method: 'POST' });
      panel.hidden = false;
      if (res.already_verified) {
        toast('Email is already verified.');
        banner?.remove();
        return;
      }
      if (res.dev_otp) {
        status.style.color = '';
        status.innerHTML = `${esc(res.message)} <strong>Dev OTP: <span class="tv-mono">${esc(res.dev_otp)}</span></strong>`;
        toast('Dev OTP generated (SMTP not configured).');
        sendBtn.textContent = 'Resend OTP';
      } else if (res.smtp_sent) {
        status.style.color = 'var(--sev-low, #16A34A)';
        status.textContent = res.message || 'Check your email for the 6-digit OTP.';
        toast('6-digit OTP sent to your email.');
        sendBtn.textContent = 'Resend OTP';
      } else {
        status.style.color = 'var(--sev-critical, #DC2626)';
        status.textContent = res.message || 'Could not send OTP email. Check SMTP settings.';
        toast('OTP email could not be sent.');
        sendBtn.textContent = 'Retry Send OTP';
      }
      input?.focus();
    } catch (err) {
      panel.hidden = false;
      status.textContent = err.message;
      toast(err.message);
      sendBtn.textContent = prevText;
    } finally {
      sendBtn.disabled = false;
    }
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const otp = (input?.value || '').trim();
    if (!/^\d{6}$/.test(otp)) {
      status.textContent = 'Enter a 6-digit numeric OTP code.';
      return;
    }
    verifyBtn.disabled = true;
    verifyBtn.textContent = 'Verifying...';
    try {
      const res = await apiFetch('/auth/otp/verify', { method: 'POST', body: { otp } });
      toast(res.message || 'Email verified successfully!');
      banner?.remove();
    } catch (err) {
      status.textContent = err.message;
      toast(err.message);
    } finally {
      verifyBtn.disabled = false;
      verifyBtn.textContent = 'Verify OTP';
    }
  });
}

  // Unread notifications badge (sidebar + topbar bell icon)
  apiFetch('/api/notifications?unread=true').then(d => {
    updateNotifBadges(d.unread_count);
  }).catch(() => {});

function initFloatingAiChat() {
  const fab = document.getElementById('tv-fab-ai');
  const box = document.getElementById('tv-mini-chat');
  const closeBtn = document.getElementById('tv-mini-chat-close');
  const form = document.getElementById('tv-mini-chat-form');
  const input = document.getElementById('tv-mini-chat-input');
  const sendBtn = document.getElementById('tv-mini-chat-send');
  const list = document.getElementById('tv-mini-chat-messages');
  if (!fab || !box || !form || !list) return;

  let convId = null;

  const appendMini = (role, html, isRawText = true) => {
    const el = document.createElement('div');
    el.className = `tv-mini-msg ${role === 'user' ? 'tv-mini-msg-user' : 'tv-mini-msg-bot'}`;
    if (isRawText) {
      el.textContent = html;
    } else {
      el.innerHTML = html;
    }
    list.appendChild(el);
    list.scrollTop = list.scrollHeight;
    return el;
  };

  fab.addEventListener('click', () => {
    box.hidden = !box.hidden;
    if (!box.hidden) {
      input?.focus();
    }
  });
  closeBtn?.addEventListener('click', () => { box.hidden = true; });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = (input?.value || '').trim();
    if (!msg) return;
    appendMini('user', msg, true);
    input.value = '';
    sendBtn.disabled = true;
    const typing = appendMini('bot', 'Thinking...', true);

    try {
      const res = await apiFetch('/api/ai/chat', {
        method: 'POST',
        body: {
          message: msg,
          conversation_id: convId,
          module_context: box.dataset.module || 'ai',
          language: document.documentElement.lang || 'en',
        },
      });
      convId = res.conversation_id || convId;
      const expl = res.ai_explanation_raw || res.ai_explanation || '';
      if (res.is_greeting) {
        typing.textContent = expl || 'Hi! How do I help you today?';
      } else {
        const cits = (res.citations || []).slice(0, 3).map(c =>
          `[${c.index}] ${c.source_url ? `<a href="${safeUrl(c.source_url)}" target="_blank" rel="noopener noreferrer">${esc(c.source_name)}</a>` : esc(c.source_name)}`
        ).join(' · ');
        typing.innerHTML = `<div>${res.ai_explanation || esc(expl)}</div>` +
          (cits ? `<div class="tv-mini-msg-cite">${cits}</div>` : '');
      }
      list.scrollTop = list.scrollHeight;
    } catch (err) {
      typing.textContent = `Sorry, I couldn't respond right now: ${err.message}`;
    } finally {
      sendBtn.disabled = false;
      input?.focus();
    }
  });
}

  initEmailOtpBanner();
  initFloatingAiChat();

  // Socket.IO live events (hourly news & advisory notifications)
  if (window.io) {
    try {
      const socket = window.io({ transports: ['websocket', 'polling'] });
      socket.on('new_article', (payload) => {
        toast(`New threat news ingested (${payload.inserted || 1} article(s)).`);
        window.dispatchEvent(new CustomEvent('tv:new_article', { detail: payload }));
      });
      socket.on('notification', (payload) => {
        toast(`Alert [${(payload.severity || 'info').toUpperCase()}]: ${payload.title || 'New advisory'}`);
        const b = document.getElementById('tv-notif-badge');
        updateNotifBadges((parseInt(b?.textContent || '0', 10) || 0) + 1);
      });
    } catch (_) {}
  }
}

document.addEventListener('DOMContentLoaded', initShell);
