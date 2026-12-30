import { apiFetch, esc, fmtDate, toast } from './core.js';

async function loadProfile() {
  try {
    const p = await apiFetch('/api/profile');
    document.getElementById('prof-name').value = p.full_name || '';
    document.getElementById('prof-org').value = p.organization || '';
    document.getElementById('prof-title').value = p.job_title || '';
    document.getElementById('prof-bio').value = p.bio || '';

    const box = document.getElementById('prof-avatar-box');
    if (p.avatar_url) {
      box.innerHTML = `<img src="${esc(p.avatar_url)}" alt="Avatar">`;
    } else {
      box.textContent = ((p.full_name || p.email || '?')[0]).toUpperCase();
    }

    document.getElementById('prof-summary').innerHTML = `
      <div><strong>Email:</strong> ${esc(p.email)}</div>
      <div><strong>Role:</strong> <span class="tv-chip">${esc(p.role.toUpperCase())}</span></div>
      <div><strong>Email verified:</strong> ${p.is_email_verified ? 'Yes' : 'Pending'}</div>
      <div><strong>Google account linked:</strong> ${p.google_linked ? 'Yes' : 'No'}</div>
      <div><strong>Preferred language:</strong> ${esc(p.preferred_language)}</div>
      <div><strong>Saved reports:</strong> ${esc(p.saved_report_count)}</div>
      <div><strong>Account created:</strong> ${fmtDate(p.created_at)}</div>
      <div><strong>Last login:</strong> ${fmtDate(p.last_login_at)}</div>
    `;
  } catch (err) { toast(err.message); }
}

document.getElementById('prof-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/api/profile', {
      method: 'PUT',
      body: {
        full_name: document.getElementById('prof-name').value,
        organization: document.getElementById('prof-org').value,
        job_title: document.getElementById('prof-title').value,
        bio: document.getElementById('prof-bio').value,
      },
    });
    toast('Profile updated.');
    loadProfile();
  } catch (err) { toast(err.message); }
});

document.getElementById('prof-avatar-input').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const fd = new FormData();
  fd.append('avatar', file);
  try {
    await apiFetch('/profile/avatar', { method: 'POST', body: fd });
    toast('Profile picture updated.');
    loadProfile();
  } catch (err) { toast(err.message); }
});

loadProfile();
