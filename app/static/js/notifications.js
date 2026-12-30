import { apiFetch, badgeSeverity, esc, fmtDate, renderError, safeUrl, toast } from './core.js';

async function loadNotifications() {
  const q = document.getElementById('notif-q').value.trim();
  const unread = document.getElementById('notif-unread').checked;
  const el = document.getElementById('notif-list');
  try {
    const data = await apiFetch(`/api/notifications?q=${encodeURIComponent(q)}&unread=${unread}`);
    ['tv-notif-badge', 'tv-topbar-notif-badge'].forEach(id => {
      const badge = document.getElementById(id);
      if (badge) {
        badge.textContent = String(data.unread_count || 0);
        badge.hidden = !data.unread_count;
      }
    });
    if (!data.items.length) {
      el.innerHTML = '<div class="tv-card tv-empty">You are all caught up. No notifications found.</div>';
      return;
    }
    el.innerHTML = data.items.map(n => `
      <div class="tv-card" style="border-left:4px solid ${n.is_read ? 'var(--tv-border)' : 'var(--tv-primary)'}">
        <div class="tv-row" style="justify-content:space-between;margin-bottom:4px">
          <div class="tv-row">${badgeSeverity(n.severity)} <span class="tv-chip">${esc(n.category)}</span> ${!n.is_read ? '<span class="tv-badge tv-badge-info">Unread</span>' : ''}</div>
          <span class="tv-muted" style="font-size:11.5px">${fmtDate(n.created_at)}</span>
        </div>
        <h3 style="margin:4px 0;font-size:15px">${esc(n.title)}</h3>
        <p class="tv-muted" style="margin:0 0 8px">${esc(n.message)}</p>
        ${n.recommended_actions ? `<div style="font-size:12.5px;margin-bottom:8px"><strong>Recommended actions:</strong> ${esc(n.recommended_actions)}</div>` : ''}
        <div class="tv-row">
          ${!n.is_read ? `<button class="tv-btn tv-btn-sm" data-read="${n.id}">Mark read</button>` : ''}
          <button class="tv-btn tv-btn-sm tv-btn-ghost" data-del="${n.id}">Delete</button>
          ${n.reference_url ? `<a class="tv-btn tv-btn-sm tv-btn-ghost" href="${safeUrl(n.reference_url)}" target="_blank" rel="noopener noreferrer">Source ↗</a>` : ''}
        </div>
      </div>
    `).join('');
    el.querySelectorAll('[data-read]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch(`/api/notifications/${b.dataset.read}/read`, { method: 'POST' });
      loadNotifications();
    }));
    el.querySelectorAll('[data-del]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch(`/api/notifications/${b.dataset.del}`, { method: 'DELETE' });
      toast('Notification removed.');
      loadNotifications();
    }));
  } catch (err) {
    renderError(el, err.message, loadNotifications);
  }
}

document.getElementById('notif-filter-btn').addEventListener('click', loadNotifications);
document.getElementById('notif-unread').addEventListener('change', loadNotifications);
document.getElementById('notif-read-all-btn').addEventListener('click', async () => {
  await apiFetch('/api/notifications/read-all', { method: 'POST' });
  toast('All notifications marked read.');
  loadNotifications();
});
loadNotifications();
