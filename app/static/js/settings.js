import { apiFetch, esc, fmtDate, renderError, toast } from './core.js';

async function loadPrefs() {
  try {
    const p = await apiFetch('/api/settings/preferences');
    document.getElementById('set-theme').value = p.theme || 'light';
    document.getElementById('set-lang').value = p.language || 'en';
    document.getElementById('set-min-sev').value = p.min_severity || 'medium';
    document.getElementById('set-email-notif').checked = !!p.email_notifications;
    document.getElementById('set-n-cve').checked = !!p.notify_cves;
    document.getElementById('set-n-adv').checked = !!p.notify_critical_advisories;
    document.getElementById('set-n-mal').checked = !!p.notify_malware;
    document.getElementById('set-n-br').checked = !!p.notify_breaches;
    document.getElementById('set-telemetry').checked = !!p.share_telemetry;
    document.getElementById('set-auth-status').textContent =
      `Role: ${p.role.toUpperCase()} · Email verified: ${p.is_email_verified ? 'Yes' : 'No'} · Google OAuth linked: ${p.google_linked ? 'Yes' : 'No'}`;
  } catch (err) { toast(err.message); }
}

async function loadSessions() {
  const el = document.getElementById('set-sessions');
  try {
    const d = await apiFetch('/api/settings/sessions');
    if (!d.sessions.length) {
      el.innerHTML = '<div class="tv-muted">No tracked sessions found.</div>';
      return;
    }
    el.innerHTML = d.sessions.map(s => `
      <div class="tv-row" style="justify-content:space-between;padding:8px;border:1px solid var(--tv-border);border-radius:8px">
        <div style="min-width:0">
          <div style="font-size:12.5px;font-weight:600">${esc(s.ip_address || 'Unknown IP')} ${s.is_current ? '<span class="tv-badge tv-badge-verified">Current</span>' : ''}</div>
          <div class="tv-muted" style="font-size:11px;word-break:break-all">${esc((s.user_agent || '').slice(0, 72))} · Last seen ${fmtDate(s.last_seen_at)}</div>
        </div>
        <button class="tv-btn tv-btn-sm" data-rev="${s.id}">Revoke</button>
      </div>
    `).join('');
    el.querySelectorAll('[data-rev]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch(`/api/settings/sessions/${b.dataset.rev}`, { method: 'DELETE' });
      toast('Session revoked.');
      loadSessions();
    }));
  } catch (err) {
    renderError(el, err.message, loadSessions);
  }
}

async function loadAdmin() {
  const srcEl = document.getElementById('admin-sources');
  const audEl = document.getElementById('admin-audit');
  if (!srcEl || !audEl) return;
  try {
    const [srcs, aud] = await Promise.all([apiFetch('/api/admin/sources'), apiFetch('/api/admin/audit-logs')]);
    srcEl.innerHTML = srcs.items.map(s => `<div class="tv-muted" style="font-size:12px"><strong>${esc(s.name)}</strong> (Tier ${s.trust_tier}) · ${esc(s.last_status)}</div>`).join('');
    audEl.innerHTML = aud.items.slice(0, 25).map(a => `<div class="tv-muted" style="font-size:11.5px">${fmtDate(a.created_at)} · <strong>${esc(a.action)}</strong> (${esc(a.module)}) [${esc(a.status)}]</div>`).join('');
  } catch (_) {}
}

document.getElementById('set-pref-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await apiFetch('/api/settings/preferences', {
      method: 'PUT',
      body: {
        theme: document.getElementById('set-theme').value,
        language: document.getElementById('set-lang').value,
        min_severity: document.getElementById('set-min-sev').value,
        email_notifications: document.getElementById('set-email-notif').checked,
        notify_cves: document.getElementById('set-n-cve').checked,
        notify_critical_advisories: document.getElementById('set-n-adv').checked,
        notify_malware: document.getElementById('set-n-mal').checked,
        notify_breaches: document.getElementById('set-n-br').checked,
        share_telemetry: document.getElementById('set-telemetry').checked,
      },
    });
    document.documentElement.setAttribute('data-theme', res.theme);
    document.documentElement.setAttribute('dir', res.rtl ? 'rtl' : 'ltr');
    toast('Preferences saved.');
  } catch (err) { toast(err.message); }
});

document.getElementById('set-pwd-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const r = await apiFetch('/api/settings/password', {
      method: 'POST',
      body: {
        current_password: document.getElementById('set-cur-pwd').value,
        new_password: document.getElementById('set-new-pwd').value,
      },
    });
    document.getElementById('set-pwd-form').reset();
    toast(r.message);
    loadSessions();
  } catch (err) { toast(err.message); }
});

document.getElementById('set-revoke-others').addEventListener('click', async () => {
  const r = await apiFetch('/api/settings/sessions/revoke-others', { method: 'POST' });
  toast(`Revoked ${r.revoked} other session(s).`);
  loadSessions();
});

document.getElementById('set-delete-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const r = await apiFetch('/api/settings/delete-account', {
      method: 'POST',
      body: { confirmation: document.getElementById('set-del-confirm').value.trim() },
    });
    window.location.href = r.redirect || '/auth/login';
  } catch (err) { toast(err.message); }
});

loadPrefs();
loadSessions();
loadAdmin();
