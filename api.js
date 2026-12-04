// Telecast client helpers. Talks to Supabase through plain fetch calls (no libraries, no Firebase).
import { config } from './config.js';

export const configured = !/PASTE/.test(config.url + config.key);
export const STATUSES = ['Available', 'Busy', 'Not Available', 'Off Campus'];
export const key = s => s.replace(/ /g, '');
export const esc = s => { const d = document.createElement('div'); d.textContent = s ?? ''; return d.innerHTML; };
export const clock = t => new Date(t).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });

const MESSAGES = {
  unauthorized: 'Please log in again.',
  too_many: 'Too many attempts. Please wait a few minutes.',
  not_available: 'That teacher is no longer available.',
  no_teacher: 'That teacher no longer exists.',
  email_taken: 'That email already has an account.',
  bad_input: 'Please check what you typed and try again.',
  busy: 'Telecast is busy right now. Please try again in a moment.',
};
export const nice = e => MESSAGES[e && e.code] || (e && e.message) || 'Something went wrong.';

export async function rpc(fn, args = {}) {
  const headers = { 'Content-Type': 'application/json', apikey: config.key };
  if (config.key.startsWith('eyJ')) headers.Authorization = 'Bearer ' + config.key;
  let r;
  try { r = await fetch(`${config.url.replace(/\/$/, '')}/rest/v1/rpc/${fn}`, { method: 'POST', headers, body: JSON.stringify(args) }); }
  catch { const e = new Error('Cannot reach the server. Check the internet connection.'); e.code = 'offline'; throw e; }
  const text = await r.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (!r.ok) { const e = new Error((body && body.message) || 'Request failed (' + r.status + ')'); e.code = body && body.message; throw e; }
  return body;
}

// Calls fn() now and then every `ms` milliseconds (never overlapping). Returns a stop function.
export function poll(fn, ms) {
  let stopped = false, timer;
  const tick = async () => {
    if (stopped) return;
    try { await fn(); } catch { /* the caller shows errors */ }
    if (!stopped) timer = setTimeout(tick, ms);
  };
  tick();
  return () => { stopped = true; clearTimeout(timer); };
}

export const getToken = role => localStorage.getItem('telecast:' + role);
export const setToken = (role, t) => (t ? localStorage.setItem('telecast:' + role, t) : localStorage.removeItem('telecast:' + role));

export async function login(role, email, password) {
  const r = await rpc('login', { p_role: role, p_email: email, p_password: password });
  if (!r.ok) { const e = new Error('Wrong email or password.'); e.code = 'bad_login'; throw e; }
  setToken(role, r.token);
}
export function logout(role) {
  const t = getToken(role);
  setToken(role, null);
  if (t) rpc('logout', { p_token: t }).catch(() => {});
}

export function setupBanner() {
  if (configured) return false;
  document.body.insertAdjacentHTML('afterbegin', '<div class="banner" style="margin:0;border-radius:0">Setup needed: put your Supabase URL and key in <b>public/config.js</b>. See SETUP.md.</div>');
  return true;
}
