'use strict';
/* global DropCrypto */
const C = DropCrypto;

// ---------- tiny DOM helpers ----------
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
  return el;
}

function guessDevice() {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'Android';
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'iPad';
  if (/Macintosh/.test(ua)) return 'Mac';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Linux/.test(ua)) return 'Linux';
  return '浏览器';
}

const MAX_TEXT_BYTES = 1400 << 10;
const isTouch = matchMedia('(pointer: coarse)').matches;
const S = {
  cfg: null,
  sid: null,
  device: '',
  key: null,           // this device's AES key (non-extractable CryptoKey)
  msgs: new Map(),     // id -> message (with .plain / .meta once decrypted)
  nodes: new Map(),    // id -> element
  thumbs: new Map(),   // blob key -> object URL of the decrypted thumbnail
  thumbJobs: new Map(), // blob key -> in-flight Promise<string|null>
  newest: 0,
  oldest: Infinity,
  hasMore: false,
  lastDay: '',
  es: null,
  queue: [],
  uploading: false,
  unread: 0,
  scrollUnread: 0,
  stick: true,
  filterType: 'all',
  searchQuery: '',
  lbUrl: null,         // fallback blob URL opened in lightbox
  pageBuild: $('meta[name="drop-build"]')?.content || '',
  pendingBuild: null,
  swReg: null,
};

// ---------- theme ----------
const THEME_ORDER = ['auto', 'light', 'dark'];
const THEME_LABELS = { auto: '主题：跟随系统', light: '主题：浅色', dark: '主题：深色' };

function applyTheme(mode) {
  const m = THEME_ORDER.includes(mode) ? mode : 'auto';
  if (m === 'auto') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', m);
  try { localStorage.setItem('drop.theme', m); } catch { /* ignore */ }
  const btn = $('#themeToggle');
  if (btn) btn.title = `${THEME_LABELS[m]}（点击切换）`;
  for (const b of $$('#themeSeg button')) {
    b.classList.toggle('active', b.dataset.themeOpt === m);
  }
}

function currentTheme() {
  try { return localStorage.getItem('drop.theme') || 'auto'; } catch { return 'auto'; }
}

applyTheme(currentTheme());

$('#themeToggle').addEventListener('click', () => {
  const cur = currentTheme();
  const next = THEME_ORDER[(THEME_ORDER.indexOf(cur) + 1) % THEME_ORDER.length];
  applyTheme(next);
  toast(THEME_LABELS[next], 1300);
});
for (const b of $$('#themeSeg button')) {
  b.addEventListener('click', () => applyTheme(b.dataset.themeOpt));
}

// ---------- password visibility toggles ----------
for (const btn of $$('.pw-eye[data-pw-target]')) {
  btn.addEventListener('click', () => {
    const inp = $('#' + btn.dataset.pwTarget);
    if (!inp) return;
    const show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    btn.classList.toggle('shown', show);
    btn.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
    inp.focus();
  });
}

function resetPasswordFields(ids) {
  for (const id of ids) {
    const inp = $('#' + id);
    if (inp) { inp.value = ''; inp.type = 'password'; }
    const eye = $(`.pw-eye[data-pw-target="${id}"]`);
    if (eye) eye.classList.remove('shown');
  }
}

// ---------- formatting ----------
const pad = n => String(n).padStart(2, '0');
const fmtTime = ms => { const d = new Date(ms); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const dayKey = ms => new Date(ms).toDateString();
function dayLabel(ms) {
  const d = new Date(ms), now = new Date();
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === now.toDateString()) return '今天';
  if (d.toDateString() === y.toDateString()) return '昨天';
  const md = `${d.getMonth() + 1}月${d.getDate()}日`;
  return d.getFullYear() === now.getFullYear() ? md : `${d.getFullYear()}年${md}`;
}
function fmtSize(n) {
  if (n < 1024) return `${n} B`;
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
}
function fmtLeft(exp) {
  const ms = exp - Date.now();
  if (ms <= 0) return '即将过期';
  const d = Math.floor(ms / 86400e3);
  if (d >= 1) return `${d} 天后过期`;
  const hrs = Math.floor(ms / 3600e3);
  return hrs >= 1 ? `${hrs} 小时后过期` : '即将过期';
}
function ago(ms) {
  const s = (Date.now() - ms) / 1000;
  if (s < 120) return '刚刚';
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
}
function stamp() {
  const d = new Date();
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}
function uaSummary(ua = '') {
  const cli = /^drop-cli\/\S+ \(([^)]+)\)/.exec(ua);
  if (cli) return `命令行 ${cli[1]}`;
  const br = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '浏览器';
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${br} · ${os}` : br;
}

let toastTimer;
function toast(text, ms = 1800) {
  const lbOpen = $('#lightbox')?.open;
  const t = lbOpen ? $('#lbToast') : $('#toast');
  const other = lbOpen ? $('#toast') : $('#lbToast');
  if (other) other.classList.remove('show');
  t.textContent = text;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), ms);
}

// ---------- API ----------
class HttpError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}
const ERRORS = {
  'too many attempts': '尝试次数过多，请 15 分钟后再试',
  'wrong password': '密码不对',
  'not enough disk space on the server': '服务器空间不足',
  'not initialised': '服务器还没有初始化账号',
  'internal server error': '服务器内部错误，请稍后重试',
};
async function api(path, { method = 'GET', json } = {}) {
  const headers = { 'X-Drop': '1' };
  let body;
  if (json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
  let r;
  try {
    r = await fetch(path, { method, headers, body, credentials: 'same-origin' });
  } catch {
    throw new HttpError(0, '网络连接失败');
  }
  const ct = r.headers.get('Content-Type') || '';
  const data = r.status === 204 ? null : ct.includes('application/json') ? await r.json().catch(() => null) : await r.text();
  if (r.status === 401 && path !== '/api/login' && path !== '/api/password') { showLogin(); throw new HttpError(401, '需要登录'); }
  if (!r.ok) {
    const msg = (data && data.error) || (typeof data === 'string' && data) || r.statusText;
    throw new HttpError(r.status, ERRORS[msg] || msg);
  }
  return data;
}

// ---------- cleanup & screens ----------
function revokeThumbs() {
  for (const url of S.thumbs.values()) URL.revokeObjectURL(url);
  S.thumbs.clear();
  S.thumbJobs.clear();
}

function closeLightbox() {
  const dlg = $('#lightbox');
  if (dlg.open) dlg.close();
  $('#lbImg').removeAttribute('src');
  $('#lbToast').classList.remove('show');
  if (S.lbUrl) { URL.revokeObjectURL(S.lbUrl); S.lbUrl = null; }
}

function clearSessionState() {
  for (const p of S.queue) {
    p.cancelled = true;
    for (const x of p.xhrs) x.abort();
    if (p.previewUrl) URL.revokeObjectURL(p.previewUrl);
  }
  S.queue = [];
  S.msgs.clear();
  S.nodes.clear();
  S.newest = 0;
  S.oldest = Infinity;
  S.hasMore = false;
  S.lastDay = '';
  S.unread = 0;
  S.scrollUnread = 0;
  S.filterType = 'all';
  S.searchQuery = '';
  document.title = 'Drop';
  revokeThumbs();
  closeLightbox();
  if ($('#settings').open) $('#settings').close();
  $('#msgs').replaceChildren();
  $('#pending').replaceChildren();
  $('#input').value = '';
  autosize();
  syncSendState();
  $('#shareBar').hidden = true;
  $('#updateBar').hidden = true;
  $('#filterBar').hidden = true;
  S.pendingBuild = null;
  $('#searchToggle').classList.remove('active');
  $('#searchInput').value = '';
  $('#searchClear').hidden = true;
  $('#toBottom').hidden = true;
  syncFilterPills();
}

function show(which) {
  for (const id of ['login', 'app']) $('#' + id).hidden = id !== which;
}

function showLogin(note = '') {
  stopEvents();
  S.cfg = null;
  S.key = null;
  S.sid = null;
  clearSessionState();
  C.clearKey().catch(() => {}); // signed out: don't leave the key on this device
  show('login');
  $('#loginErr').textContent = note;
  setTimeout(() => $('#password').focus(), 50);
}

// One password: it is stretched here into a login key (sent to the server)
// and a key-encryption key (kept here) that unwraps the data key.
$('#loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const btn = e.target.querySelector('button[type="submit"]');
  btn.disabled = true;
  $('#loginErr').textContent = '';
  $('#loginBusy').hidden = false;
  try {
    const pre = await api('/api/prelogin');
    const { auth, kek } = await C.deriveKeys($('#password').value, pre.salt, pre.iter);
    const r = await api('/api/login', { method: 'POST', json: {
      auth, client: 'web', device: localStorage.getItem('drop.device') || guessDevice(),
    } });
    let key;
    try {
      key = await C.unwrapKey(kek, r.wrapped);
    } catch {
      await api('/api/logout', { method: 'POST' }).catch(() => {});
      throw new Error('无法解开加密钥匙');
    }
    await C.saveKey(key, r.sid);
    resetPasswordFields(['password']);
    await boot();
  } catch (err) {
    $('#loginErr').textContent = err.message;
  } finally {
    btn.disabled = false;
    $('#loginBusy').hidden = true;
  }
});

async function boot() {
  try {
    S.cfg = await api('/api/me');
  } catch (e) {
    if (e.status === 401) return;
    toast('连接失败，正在重试…');
    setTimeout(boot, 3000);
    return;
  }
  S.sid = S.cfg.sid;
  S.device = S.cfg.device;
  let rec = null;
  try { rec = await C.loadKey(); } catch { /* no IndexedDB */ }
  if (rec && rec.key && rec.sid === S.sid) {
    S.key = rec.key;
    await enterApp();
  } else {
    // Logged in but this device has no key (e.g. site data cleared): log in again.
    await api('/api/logout', { method: 'POST' }).catch(() => {});
    showLogin();
  }
}

// ---------- decrypting messages ----------
async function prepare(m) {
  m.bad = false;
  try {
    if (m.kind === 'text') {
      m.plain = await C.openText(S.key, 'text', m.text);
    } else if (!m.meta) {
      const meta = JSON.parse(await C.openText(S.key, 'meta', m.file.meta));
      if (!C.validateMeta(meta, m.file.size)) throw new Error('bad meta');
      m.meta = meta;
    }
  } catch {
    m.bad = true;
  }
  return m;
}

async function enterApp() {
  show('app');
  S.msgs.clear();
  S.nodes.clear();
  revokeThumbs();
  S.newest = 0;
  S.oldest = Infinity;
  let res;
  try {
    res = await api('/api/messages?limit=60');
  } catch (e) {
    if (e.status === 401) return;
    toast('加载消息失败，正在重试…', 2500);
    setTimeout(() => { if (S.key) enterApp(); }, 3000);
    return;
  }
  await Promise.all(res.messages.map(prepare));
  ingest(res.messages);
  S.hasMore = res.more;
  renderAll();
  scrollToBottom();
  startEvents();
  registerSW();
  if (S.cfg) onServerBuild(S.cfg.build);
  const failed = location.search.includes('share_failed');
  await processShares();
  if (failed) toast('分享的内容没有收到，请再分享一次', 4000);
  if (!isTouch) $('#input').focus();
}

// ---------- search & filtering ----------
const isFiltering = () => S.filterType !== 'all' || S.searchQuery.length > 0;

function matchesFilter(m) {
  if (S.filterType === 'text' && m.kind !== 'text') return false;
  if (S.filterType === 'file' && m.kind !== 'file') return false;
  if (S.filterType === 'pinned' && !m.pinned) return false;
  if (S.searchQuery) {
    const q = S.searchQuery;
    const hay = m.kind === 'text'
      ? (m.plain || '')
      : `${(m.meta && m.meta.name) || ''} ${m.device || ''}`;
    if (!hay.toLowerCase().includes(q) && !(m.device || '').toLowerCase().includes(q)) return false;
  }
  return true;
}

function syncFilterPills() {
  for (const p of $$('.filter-pills .pill')) {
    p.classList.toggle('active', p.dataset.filter === S.filterType);
  }
}

function updateEmptyAndFilterUI(shownCount) {
  const total = S.msgs.size;
  const hasPending = $('#pending').children.length > 0;
  $('#empty').hidden = total > 0 || hasPending;
  $('#filterEmpty').hidden = !(isFiltering() && total > 0 && shownCount === 0);
  $('#loadMore').hidden = !S.hasMore;
  $('#filterCount').textContent = isFiltering() ? `已加载中匹配 ${shownCount} / ${total} 条` : '';
}

function applyFilter() {
  let shown = 0;
  const filtering = isFiltering();
  for (const [id, m] of S.msgs) {
    const n = S.nodes.get(id);
    if (!n) continue;
    const ok = !filtering || matchesFilter(m);
    n.hidden = !ok;
    if (ok) shown++;
  }
  syncDayVisibility();
  updateEmptyAndFilterUI(shown);
}

function syncDayVisibility() {
  let curDay = null;
  let dayHasVisible = false;
  for (const child of $('#msgs').children) {
    if (child.classList.contains('day')) {
      if (curDay) curDay.hidden = !dayHasVisible;
      curDay = child;
      dayHasVisible = false;
    } else if (!child.hidden) {
      dayHasVisible = true;
    }
  }
  if (curDay) curDay.hidden = !dayHasVisible;
}

function toggleSearch(force) {
  const bar = $('#filterBar');
  const open = force !== undefined ? force : bar.hidden;
  bar.hidden = !open;
  $('#searchToggle').classList.toggle('active', open);
  if (open) {
    $('#searchInput').focus();
    $('#searchInput').select();
  } else {
    S.searchQuery = '';
    S.filterType = 'all';
    $('#searchInput').value = '';
    $('#searchClear').hidden = true;
    syncFilterPills();
    applyFilter();
  }
}

$('#searchToggle').addEventListener('click', () => toggleSearch());
$('#searchInput').addEventListener('input', e => {
  const v = e.target.value.trim().toLowerCase();
  S.searchQuery = v;
  $('#searchClear').hidden = !e.target.value;
  applyFilter();
});
$('#searchClear').addEventListener('click', () => {
  $('#searchInput').value = '';
  $('#searchClear').hidden = true;
  S.searchQuery = '';
  applyFilter();
  $('#searchInput').focus();
});
for (const p of $$('.filter-pills .pill')) {
  p.addEventListener('click', () => {
    S.filterType = p.dataset.filter;
    syncFilterPills();
    applyFilter();
  });
}

window.addEventListener('keydown', e => {
  if ($('#app').hidden || $('#settings').open || $('#lightbox').open) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    toggleSearch(true);
    return;
  }
  if (e.key === '/' && document.activeElement !== $('#input') && document.activeElement !== $('#searchInput')) {
    e.preventDefault();
    toggleSearch(true);
    return;
  }
  if (e.key === 'Escape' && !$('#filterBar').hidden) {
    toggleSearch(false);
  }
});

// ---------- message rendering ----------
function ingest(list) {
  for (const m of list) {
    S.msgs.set(m.id, m);
    if (m.id > S.newest) S.newest = m.id;
    if (m.id < S.oldest) S.oldest = m.id;
  }
}

const daySep = ms => h('div', { class: 'day', 'data-day': dayKey(ms) }, h('span', { text: dayLabel(ms) }));

function renderAll() {
  const ids = [...S.msgs.keys()].sort((a, b) => a - b);
  const out = [];
  let last = '';
  for (const id of ids) {
    const m = S.msgs.get(id);
    const day = dayKey(m.created);
    if (day !== last) { out.push(daySep(m.created)); last = day; }
    let n = S.nodes.get(id);
    if (!n) { n = msgNode(m); S.nodes.set(id, n); }
    out.push(n);
  }
  S.lastDay = last;
  $('#msgs').replaceChildren(...out);
  applyFilter();
}

// appendMsg adds a message newer than everything shown without re-laying out
// the list (moving nodes would pause playing media).
function appendMsg(m, animate = true) {
  const day = dayKey(m.created);
  if (day !== S.lastDay) { $('#msgs').append(daySep(m.created)); S.lastDay = day; }
  const n = msgNode(m);
  if (animate) n.classList.add('fresh');
  if (isFiltering() && !matchesFilter(m)) n.hidden = true;
  S.nodes.set(m.id, n);
  $('#msgs').append(n);
  syncDayVisibility();
  updateEmptyAndFilterUI(countVisible());
}

// prependOlder inserts older history before existing nodes without moving
// currently rendered media elements.
function prependOlder(older) {
  const container = $('#msgs');
  const firstChild = container.firstElementChild;
  const firstExistingDay = firstChild && firstChild.classList.contains('day') ? firstChild.dataset.day : '';
  const frag = document.createDocumentFragment();
  let last = '';
  for (const m of older) {
    if (S.nodes.has(m.id)) continue;
    const day = dayKey(m.created);
    if (day !== last) { frag.append(daySep(m.created)); last = day; }
    const n = msgNode(m);
    if (isFiltering() && !matchesFilter(m)) n.hidden = true;
    S.nodes.set(m.id, n);
    frag.append(n);
  }
  if (firstExistingDay && last === firstExistingDay) {
    firstChild.remove();
  }
  container.prepend(frag);
  if (!S.lastDay && last) S.lastDay = last;
  syncDayVisibility();
  updateEmptyAndFilterUI(countVisible());
}

function countVisible() {
  let c = 0;
  for (const n of S.nodes.values()) if (!n.hidden) c++;
  return c;
}

function nearBottom() {
  const el = $('#list');
  return el.scrollHeight - el.scrollTop - el.clientHeight < 160;
}

function updateToBottomBtn() {
  const el = $('#list');
  const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
  const showBtn = dist > 320;
  $('#toBottom').hidden = !showBtn;
  if (!showBtn) S.scrollUnread = 0;
  const badge = $('#toBottomBadge');
  badge.hidden = S.scrollUnread <= 0;
  badge.textContent = S.scrollUnread > 99 ? '99+' : String(S.scrollUnread);
}

function scrollToBottom(smooth = false) {
  const el = $('#list');
  S.stick = true;
  S.scrollUnread = 0;
  if (smooth) el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
  else el.scrollTop = el.scrollHeight;
  requestAnimationFrame(() => {
    if (!smooth) el.scrollTop = el.scrollHeight;
    updateToBottomBtn();
  });
}

$('#toBottom').addEventListener('click', () => scrollToBottom(true));

// Media grows when it loads; stay pinned to the bottom if the reader was there.
$('#list').addEventListener('scroll', () => {
  S.stick = nearBottom();
  updateToBottomBtn();
}, { passive: true });
$('#list').addEventListener('load', () => { if (S.stick) $('#list').scrollTop = $('#list').scrollHeight; }, true);
$('#list').addEventListener('loadedmetadata', () => { if (S.stick) $('#list').scrollTop = $('#list').scrollHeight; }, true);

function addMsg(m, own = false) {
  if (S.msgs.has(m.id)) { updateMsg(m); return; }
  const stick = own || nearBottom();
  const isNewest = m.id > S.newest;
  S.msgs.set(m.id, m);
  if (m.id < S.oldest) S.oldest = m.id;
  if (isNewest) { S.newest = m.id; appendMsg(m, true); } else renderAll();
  if (stick) {
    scrollToBottom();
  } else {
    S.scrollUnread++;
    updateToBottomBtn();
  }
  if (!own && document.hidden && m.from !== S.sid) {
    S.unread++;
    document.title = `(${S.unread}) Drop`;
  }
}

function updateMsg(m) {
  const prev = S.msgs.get(m.id);
  if (prev && m.kind === 'file' && !m.meta && prev.meta) m.meta = prev.meta;
  if (prev && m.kind === 'text' && m.plain === undefined) { m.plain = prev.plain; m.bad = prev.bad; }
  S.msgs.set(m.id, m);
  const old = S.nodes.get(m.id);
  const n = msgNode(m);
  if (isFiltering() && !matchesFilter(m)) n.hidden = true;
  S.nodes.set(m.id, n);
  if (old && old.isConnected) old.replaceWith(n);
  syncDayVisibility();
  updateEmptyAndFilterUI(countVisible());
}

function removeMsg(id) {
  const prev = S.msgs.get(id);
  if (!prev) return;
  if (prev.file && prev.file.key && S.thumbs.has(prev.file.key)) {
    URL.revokeObjectURL(S.thumbs.get(prev.file.key));
    S.thumbs.delete(prev.file.key);
    S.thumbJobs.delete(prev.file.key);
  }
  S.msgs.delete(id);
  const n = S.nodes.get(id);
  S.nodes.delete(id);
  if (n && n.isConnected) {
    const before = n.previousElementSibling;
    const after = n.nextElementSibling;
    n.remove();
    // Remove orphaned day separator without re-rendering other nodes (keeps media playing).
    if (before && before.classList.contains('day') && (!after || after.classList.contains('day'))) {
      before.remove();
    }
  }
  // Recompute lastDay from the last remaining day header.
  const days = $$('#msgs > .day');
  S.lastDay = days.length ? days[days.length - 1].dataset.day : '';
  syncDayVisibility();
  updateEmptyAndFilterUI(countVisible());
}

function linkify(text) {
  const frag = document.createDocumentFragment();
  const re = /\bhttps?:\/\/[^\s<>"'，。！？；：、）】》]+/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    const url = m[0].replace(/[.,;:!?)\]]+$/, '');
    frag.append(text.slice(last, m.index), h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text: url }));
    last = m.index + url.length;
    re.lastIndex = last;
  }
  frag.append(text.slice(last));
  return frag;
}

const swActive = () => !!(navigator.serviceWorker && navigator.serviceWorker.controller);
// The name is never put in the URL: if a request ever bypasses the service
// worker, it must not leak the file name to Cloudflare or server logs.
const decURL = (m, dl) => `/dec/${m.id}${dl ? '?dl=1' : ''}`;
const extOf = name => { const i = name.lastIndexOf('.'); return i > 0 && name.length - i <= 6 ? name.slice(i + 1) : 'FILE'; };

function extClass(ext) {
  const e = ext.toLowerCase();
  if (e === 'pdf') return 'ext-pdf';
  if (/^(zip|rar|7z|tar|gz|bz2|xz|tgz|zst)$/.test(e)) return 'ext-zip';
  if (/^(mp4|mov|mkv|webm|avi|m4v|flv|wmv)$/.test(e)) return 'ext-vid';
  if (/^(mp3|wav|flac|aac|ogg|m4a|opus|wma)$/.test(e)) return 'ext-aud';
  if (/^(apk|ipa|dmg|exe|msi|deb|rpm|pkg|appimage)$/.test(e)) return 'ext-app';
  if (/^(js|ts|jsx|tsx|py|go|rs|java|c|cpp|h|hpp|sh|json|yaml|yml|toml|xml|html|css|sql|md)$/.test(e)) return 'ext-code';
  if (/^(doc|docx|xls|xlsx|ppt|pptx|txt|csv|rtf|pages|numbers|key)$/.test(e)) return 'ext-doc';
  if (/^(jpg|jpeg|png|gif|webp|avif|heic|svg|bmp|ico|psd)$/.test(e)) return 'ext-img';
  return '';
}

async function loadThumb(m, img) {
  const key = m.file.key;
  let url = S.thumbs.get(key);
  if (!url) {
    let job = S.thumbJobs.get(key);
    if (!job) {
      job = (async () => {
        const r = await fetch(`/t/${key}`, { credentials: 'same-origin' });
        if (!r.ok) throw new Error(r.status);
        const pt = await C.open(S.key, 'thumb', new Uint8Array(await r.arrayBuffer()));
        const u = URL.createObjectURL(new Blob([pt], { type: 'image/jpeg' }));
        S.thumbs.set(key, u);
        return u;
      })().finally(() => S.thumbJobs.delete(key));
      S.thumbJobs.set(key, job);
    }
    try {
      url = await job;
    } catch {
      img.alt = '预览加载失败';
      return;
    }
  }
  img.src = url;
}

// Without an active service worker (first visit, or a browser without one),
// decrypt the whole file in memory instead of streaming it.
async function decryptBlob(m) {
  const { size, chunk: P, n, nonce, mime } = m.meta;
  const base = C.b64d(nonce);
  const parts = [];
  let fullBuf = null;
  for (let i = 0; i < n; i++) {
    const pl = Math.min(P, size - i * P);
    const cs = i * (P + 16);
    let ct;
    if (fullBuf) {
      ct = fullBuf.subarray(cs, cs + pl + 16);
    } else {
      const r = await fetch(`/f/${m.file.key}/x`, { credentials: 'same-origin', headers: { Range: `bytes=${cs}-${cs + pl + 15}` } });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const buf = new Uint8Array(await r.arrayBuffer());
      if (r.status === 200) {
        fullBuf = buf;
        ct = fullBuf.subarray(cs, cs + pl + 16);
      } else {
        ct = buf;
      }
    }
    parts.push(await C.decChunk(S.key, base, i, n, ct));
  }
  return new Blob(parts, { type: C.INLINE.has(mime) ? mime : 'application/octet-stream' });
}

async function fallbackDownload(m) {
  toast('正在解密…', 60000);
  try {
    const url = URL.createObjectURL(await decryptBlob(m));
    const a = h('a', { href: url, download: C.cleanName(m.meta.name) });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 120000);
    toast('已解密');
  } catch (e) {
    toast('解密失败：' + e.message, 3000);
  }
}

function onFileClick(e, m) {
  if (swActive()) return; // the service worker serves /dec/ links
  e.preventDefault();
  fallbackDownload(m);
}

// ---------- in-app image lightbox ----------
async function openLightbox(m) {
  const dlg = $('#lightbox');
  const img = $('#lbImg');
  const loading = $('#lbLoading');
  const name = C.cleanName(m.meta.name);
  if (S.lbUrl) { URL.revokeObjectURL(S.lbUrl); S.lbUrl = null; }
  $('#lbTitle').textContent = name;
  $('#lbMeta').textContent = `${fmtSize(m.meta.size)}${m.meta.w && m.meta.h ? ` · ${m.meta.w}×${m.meta.h}` : ''}`;
  const openBtn = $('#lbOpen');
  const dlBtn = $('#lbDownload');
  const copyBtn = $('#lbCopy');
  openBtn.href = decURL(m);
  dlBtn.href = decURL(m, true);
  dlBtn.removeAttribute('download');
  openBtn.onclick = e => onFileClick(e, m);
  dlBtn.onclick = e => onFileClick(e, m);
  copyBtn.onclick = () => copyImage(m);

  // Show cached thumbnail immediately while full resolution decrypts.
  const thumbUrl = S.thumbs.get(m.file.key);
  if (thumbUrl) img.src = thumbUrl;
  else img.removeAttribute('src');
  loading.hidden = false;
  if (!dlg.open) dlg.showModal();

  try {
    let fullUrl;
    if (swActive()) {
      fullUrl = decURL(m);
    } else {
      fullUrl = URL.createObjectURL(await decryptBlob(m));
      S.lbUrl = fullUrl;
    }
    if (!dlg.open) return;
    await new Promise((resolve, reject) => {
      const pre = new Image();
      pre.onload = resolve;
      pre.onerror = () => reject(new Error('加载失败'));
      pre.src = fullUrl;
    });
    if (dlg.open) img.src = fullUrl;
  } catch {
    if (dlg.open) toast('原图加载失败，当前显示缩略图', 2500);
  } finally {
    loading.hidden = true;
  }
}

$('#lbClose').addEventListener('click', closeLightbox);
$('#lbStage').addEventListener('click', e => { if (e.target === $('#lbStage')) closeLightbox(); });
$('#lightbox').addEventListener('close', () => {
  $('#lbImg').removeAttribute('src');
  $('#lbToast').classList.remove('show');
  if (S.lbUrl) { URL.revokeObjectURL(S.lbUrl); S.lbUrl = null; }
});

function fileBubble(m) {
  if (m.bad || !m.meta) {
    return h('div', { class: 'bubble file bad' }, h('div', { class: 'ext', text: '?' }),
      h('div', { class: 'finfo' }, h('div', { class: 'fname', text: '无法解密的文件' }), h('div', { class: 'fsize', text: fmtSize(m.file.size) })));
  }
  const f = m.meta;
  const name = C.cleanName(f.name);
  const caption = h('div', { class: 'caption', text: `${name} · ${fmtSize(f.size)}`, title: name });
  if (m.file.thumb) {
    const w = f.w || 240, hh = f.h || 180;
    const s = Math.min(1, 320 / w, 360 / hh);
    const img = h('img', { alt: name });
    img.style.width = `${Math.round(w * s)}px`;
    img.style.aspectRatio = `${w} / ${hh}`;
    loadThumb(m, img);
    return [h('a', {
      class: 'bubble media',
      href: decURL(m),
      onclick: e => {
        if (e.metaKey || e.ctrlKey || e.shiftKey) return onFileClick(e, m);
        e.preventDefault();
        openLightbox(m);
      },
    }, img), caption];
  }
  if (/^video\/(mp4|webm)$/.test(f.mime) && swActive()) {
    return [h('div', { class: 'bubble media' }, h('video', { src: decURL(m), controls: true, preload: 'metadata', playsinline: true })), caption];
  }
  if (/^audio\//.test(f.mime) && swActive()) {
    return [h('div', { class: 'bubble' }, h('audio', { src: decURL(m), controls: true, preload: 'none' })), caption];
  }
  const ext = extOf(name);
  // Omit the HTML `download` attribute on /dec/ links: Chromium/Edge bypass
  // the Service Worker for `<a download>`, hitting the server with 404.
  // The SW returns `Content-Disposition: attachment` so navigation downloads in place.
  return h('a', { class: 'bubble file', href: decURL(m, true), onclick: e => onFileClick(e, m) },
    h('div', { class: `ext ${extClass(ext)}`, text: ext.slice(0, 5) }),
    h('div', { class: 'finfo' }, h('div', { class: 'fname', text: name }), h('div', { class: 'fsize', text: fmtSize(f.size) })));
}

function actBtn(label, fn, cls = '') {
  return h('button', { class: `act ${cls}`, type: 'button', text: label, onclick: fn });
}

// Two-tap confirmation instead of a modal.
function confirmBtn(label, onConfirm, cls = 'act danger', armedLabel = `确认${label}`) {
  let armed = null;
  const b = h('button', { class: cls, type: 'button', text: label });
  b.addEventListener('click', () => {
    if (armed) { clearTimeout(armed); armed = null; b.textContent = label; b.classList.remove('arm'); onConfirm(); return; }
    b.textContent = armedLabel;
    b.classList.add('arm');
    armed = setTimeout(() => { armed = null; b.textContent = label; b.classList.remove('arm'); }, 6000);
  });
  return b;
}

function isImageMsg(m) {
  if (!m || m.kind !== 'file' || m.bad || !m.meta) return false;
  const mime = (m.meta.mime || '').toLowerCase();
  return !!(m.file && m.file.thumb) || (mime.startsWith('image/') && C.INLINE.has(mime));
}

async function fetchDecryptedBlob(m) {
  if (swActive()) {
    try {
      const r = await fetch(decURL(m), { credentials: 'same-origin' });
      if (r.ok) return await r.blob();
    } catch { /* fall back to direct decryption */ }
  }
  return await decryptBlob(m);
}

async function imageToPngBlob(blob) {
  if (blob.type === 'image/png') return blob;
  let bmp = null;
  let url = null;
  try {
    let src, w, hh;
    if ('createImageBitmap' in window) {
      bmp = await createImageBitmap(blob, { imageOrientation: 'from-image' });
      src = bmp; w = bmp.width; hh = bmp.height;
    } else {
      url = URL.createObjectURL(blob);
      const img = await new Promise((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('图片解码失败'));
        el.src = url;
      });
      src = img; w = img.naturalWidth; hh = img.naturalHeight;
    }
    const cv = document.createElement('canvas');
    cv.width = w;
    cv.height = hh;
    const ctx = cv.getContext('2d');
    ctx.drawImage(src, 0, 0);
    const png = await new Promise(r => cv.toBlob(r, 'image/png'));
    if (!png) throw new Error('图片转换失败');
    return png;
  } finally {
    if (bmp) bmp.close();
    if (url) URL.revokeObjectURL(url);
  }
}

async function copyImage(m) {
  if (!navigator.clipboard || typeof navigator.clipboard.write !== 'function' || typeof ClipboardItem === 'undefined') {
    toast('当前浏览器不支持复制图片，请右键复制或下载', 3000);
    return;
  }
  toast('正在复制图片…', 15000);
  try {
    const pngPromise = (async () => imageToPngBlob(await fetchDecryptedBlob(m)))();
    try {
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngPromise })]);
    } catch {
      const png = await pngPromise;
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
    }
    toast('已复制图片');
  } catch (e) {
    toast('复制图片失败：' + (e && e.message ? e.message : '请右键复制或下载'), 3200);
  }
}

function textBubble(m) {
  if (m.bad) return h('div', { class: 'bubble text bad', text: '（无法解密：可能是用另一个账号加密的）' });
  const text = m.plain || '';
  const lineCount = (text.match(/\n/g) || []).length + 1;
  const isLong = lineCount > 14 || text.length > 600;
  const bubble = h('div', {
    class: 'bubble text' + (isLong ? ' clamp' : ''),
    title: '点击复制',
    onclick: e => {
      if (e.target.closest('a')) return;
      const sel = window.getSelection && window.getSelection();
      if (sel && sel.toString().length > 0) return;
      copyText(text);
    },
  }, linkify(text));
  if (!isLong) return bubble;
  const toggle = h('button', {
    class: 'expand-btn',
    type: 'button',
    text: `展开全文（${text.length} 字）`,
    onclick: () => {
      const clamped = bubble.classList.toggle('clamp');
      toggle.textContent = clamped ? `展开全文（${text.length} 字）` : '收起';
    },
  });
  return [bubble, toggle];
}

function msgNode(m) {
  const mine = m.from === S.sid;
  const meta = h('div', { class: 'meta' },
    h('span', { text: m.device || '未知设备' }),
    h('time', { text: fmtTime(m.created), title: new Date(m.created).toLocaleString() }));
  if (m.pinned) meta.append(h('span', { class: 'tag', text: '已保留' }));
  else if (m.expires) meta.append(h('span', { text: '· ' + fmtLeft(m.expires) }));

  const actions = h('div', { class: 'actions' });
  if (m.kind === 'text') {
    if (!m.bad) actions.append(actBtn('复制', () => copyText(m.plain)));
  } else if (!m.bad && m.meta) {
    if (isImageMsg(m)) actions.append(actBtn('复制图片', () => copyImage(m)));
    actions.append(h('a', { class: 'act', href: decURL(m, true), text: '下载', onclick: e => onFileClick(e, m) }));
  }
  const ttl = m.kind === 'file' ? S.cfg.fileTTLDays : S.cfg.textTTLDays;
  if (ttl > 0 || m.pinned) actions.append(actBtn(m.pinned ? '取消保留' : '永久保留', () => setPinned(m, !m.pinned)));
  actions.append(confirmBtn('删除', () => deleteMsg(m)));
  meta.append(actions);

  const body = m.kind === 'text' ? textBubble(m) : fileBubble(m);
  return h('article', { class: 'msg' + (mine ? ' mine' : ''), 'data-id': m.id }, meta, body);
}

async function copyText(t, doneMsg = '已复制') {
  try {
    await navigator.clipboard.writeText(t);
  } catch {
    const ta = h('textarea', { class: 'sr-only' });
    ta.value = t;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(doneMsg);
}

async function setPinned(m, pinned) {
  try { updateMsg(await api(`/api/messages/${m.id}`, { method: 'PATCH', json: { pinned } })); }
  catch (e) { toast('操作失败：' + e.message); }
}

async function deleteMsg(m) {
  try { await api(`/api/messages/${m.id}`, { method: 'DELETE' }); removeMsg(m.id); }
  catch (e) { if (e.status === 404) removeMsg(m.id); else toast('删除失败：' + e.message); }
}

// ---------- live updates ----------
function setStatus(ok) {
  const d = $('#status');
  d.className = 'dot ' + (ok ? 'ok' : 'bad');
  d.title = ok ? '已实时连接' : '连接断开，正在重连';
}

function stopEvents() {
  if (S.es) { S.es.close(); S.es = null; }
}

function startEvents() {
  stopEvents();
  const es = new EventSource('/api/events');
  S.es = es;
  es.onopen = () => { setStatus(true); catchUp(); };
  es.onerror = () => {
    setStatus(false);
    if (es.readyState === EventSource.CLOSED && S.es === es) {
      // Closed for good (e.g. this device was signed out): check, then retry.
      S.es = null;
      setTimeout(async () => {
        try { await api('/api/me'); if (!S.es && S.key) startEvents(); } catch { /* login shown on 401 */ }
      }, 3000);
    }
  };
  es.addEventListener('ver', e => {
    try { onServerBuild(JSON.parse(e.data).build); } catch { /* ignore */ }
  });
  es.addEventListener('msg', async e => addMsg(await prepare(JSON.parse(e.data))));
  es.addEventListener('upd', async e => updateMsg(await prepare(JSON.parse(e.data))));
  es.addEventListener('del', e => removeMsg(JSON.parse(e.data).id));
}

let catching = false;
async function catchUp() {
  if (catching || !S.key) return;
  catching = true;
  try {
    for (;;) {
      const res = await api(`/api/messages?after=${S.newest}&limit=200`);
      for (const m of res.messages) addMsg(await prepare(m));
      if (!res.more) break;
    }
  } catch { /* next reconnect retries */ }
  finally { catching = false; }
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden || !S.key || $('#app').hidden) return;
  S.unread = 0;
  document.title = 'Drop';
  // Mobile browsers often kill background connections.
  if (!S.es || S.es.readyState === EventSource.CLOSED) startEvents();
  else catchUp();
});

// ---------- history ----------
async function loadOlder() {
  const btn = $('#loadMore');
  if (btn.disabled || !S.hasMore || !S.key) return;
  btn.disabled = true;
  try {
    const res = await api(`/api/messages?before=${S.oldest}&limit=60`);
    await Promise.all(res.messages.map(prepare));
    const el = $('#list');
    const fromBottom = el.scrollHeight - el.scrollTop;
    ingest(res.messages);
    S.hasMore = res.more;
    prependOlder(res.messages);
    el.scrollTop = el.scrollHeight - fromBottom;
  } catch (e) {
    toast('加载失败：' + e.message);
  } finally {
    btn.disabled = false;
  }
}
$('#loadMore').addEventListener('click', loadOlder);
new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) loadOlder(); }, { root: $('#list') }).observe($('#loadMore'));

// ---------- composing text ----------
const input = $('#input');
const sendBtn = $('#send');
const utf8Len = s => new TextEncoder().encode(s).length;

function syncSendState() {
  sendBtn.disabled = !input.value.trim();
}

function autosize() {
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight + 2, window.innerHeight * 0.4) + 'px';
}

input.addEventListener('input', () => { autosize(); syncSendState(); });
input.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.keyCode !== 229 && !isTouch) {
    e.preventDefault();
    sendText();
  }
});
$('#composer').addEventListener('submit', e => { e.preventDefault(); sendText(); });

async function sendText(text) {
  const fromInput = text === undefined;
  if (fromInput) text = input.value;
  if (!text.trim()) return;
  if (utf8Len(text) > MAX_TEXT_BYTES) {
    toast('文字过长（超过 1.4 MB），请保存为文件再发送', 3500);
    return;
  }
  if (fromInput) { input.value = ''; autosize(); syncSendState(); }
  try {
    const m = await api('/api/text', { method: 'POST', json: { text: await C.sealText(S.key, 'text', text) } });
    m.plain = text;
    addMsg(m, true);
  } catch (e) {
    if (fromInput && !input.value) { input.value = text; autosize(); syncSendState(); }
    toast('发送失败：' + e.message, 3000);
  }
}

// ---------- files in ----------
$('#attach').addEventListener('click', () => $('#fileInput').click());
$('#fileInput').addEventListener('change', e => {
  enqueue([...e.target.files]);
  e.target.value = '';
});

// Global paste: lets users paste screenshots/files from anywhere in the app.
window.addEventListener('paste', e => {
  if ($('#app').hidden || $('#settings').open || $('#lightbox').open) return;
  const files = [...(e.clipboardData?.files || [])];
  if (!files.length) return;
  e.preventDefault();
  enqueue(files.map(f => /^image\.\w+$/i.test(f.name) || !f.name
    ? new File([f], `截图-${stamp()}.${(f.type.split('/')[1] || 'png').replace('jpeg', 'jpg')}`, { type: f.type })
    : f));
});

let dragDepth = 0;
const hasFiles = e => [...(e.dataTransfer?.types || [])].includes('Files');
window.addEventListener('dragenter', e => { if (!hasFiles(e) || $('#app').hidden) return; e.preventDefault(); dragDepth++; $('#dropOverlay').hidden = false; });
window.addEventListener('dragover', e => { if (hasFiles(e) && !$('#app').hidden) e.preventDefault(); });
window.addEventListener('dragleave', e => { if (!hasFiles(e)) return; if (--dragDepth <= 0) { dragDepth = 0; $('#dropOverlay').hidden = true; } });
window.addEventListener('drop', e => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  $('#dropOverlay').hidden = true;
  if ($('#app').hidden) return;
  const items = [...(e.dataTransfer?.items || [])];
  const files = [];
  let skippedDirs = 0;
  if (items.length && items.some(it => typeof it.webkitGetAsEntry === 'function')) {
    for (const it of items) {
      if (it.kind !== 'file') continue;
      const entry = it.webkitGetAsEntry();
      if (entry && entry.isDirectory) { skippedDirs++; continue; }
      const f = it.getAsFile();
      if (f) files.push(f);
    }
  } else {
    files.push(...e.dataTransfer.files);
  }
  if (skippedDirs > 0) toast('暂不支持直接拖入文件夹，请先打包成 zip', 3200);
  if (files.length) enqueue(files);
});

// ---------- encrypted uploads ----------
const MIME = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', heic: 'image/heic',
  mp4: 'video/mp4', m4v: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', mkv: 'video/x-matroska',
  mp3: 'audio/mpeg', m4a: 'audio/mp4', aac: 'audio/aac', flac: 'audio/flac', wav: 'audio/wav', ogg: 'audio/ogg',
  pdf: 'application/pdf', txt: 'text/plain', log: 'text/plain', md: 'text/markdown', zip: 'application/zip',
  apk: 'application/vnd.android.package-archive',
};
const guessMime = name => MIME[(name.split('.').pop() || '').toLowerCase()] || 'application/octet-stream';

function cleanupPending(p) {
  if (p.previewUrl) { URL.revokeObjectURL(p.previewUrl); p.previewUrl = null; }
  p.el.remove();
  updateEmptyAndFilterUI(countVisible());
}

function enqueue(files) {
  let added = 0;
  for (const file of files) {
    if (S.cfg && file.size > S.cfg.maxFile) { toast(`${file.name} 超过 ${fmtSize(S.cfg.maxFile)} 上限`, 3000); continue; }
    const previewUrl = /^image\//.test(file.type) && file.size < 40e6 ? URL.createObjectURL(file) : null;
    const p = { file, id: null, cancelled: false, xhrs: new Set(), previewUrl };
    p.el = pendingNode(p);
    $('#pending').append(p.el);
    S.queue.push(p);
    added++;
  }
  if (!added) return;
  $('#empty').hidden = true;
  scrollToBottom();
  pump();
}

async function pump() {
  if (S.uploading) return;
  S.uploading = true;
  while (S.queue.length) {
    const p = S.queue.shift();
    if (p.cancelled) { cleanupPending(p); continue; }
    try {
      await uploadFile(p);
      cleanupPending(p);
    } catch (e) {
      if (p.cancelled) cleanupPending(p);
      else markFailed(p, e);
    }
  }
  S.uploading = false;
}

function pendingNode(p) {
  const thumb = p.previewUrl ? h('img', { class: 'pending-thumb', src: p.previewUrl, alt: '' }) : null;
  return h('article', { class: 'msg mine pending fresh' },
    h('div', { class: 'meta' }, h('span', { class: 'pmeta', text: '加密发送中' }),
      h('div', { class: 'actions' }, actBtn('取消', () => cancelUpload(p)))),
    h('div', { class: 'bubble' },
      h('div', { class: 'pending-head' },
        thumb,
        h('div', { class: 'finfo' },
          h('div', { class: 'fname', text: p.file.name || '未命名文件' }),
          h('div', { class: 'pstatus', text: `等待中 · ${fmtSize(p.file.size)}` }))),
      h('div', { class: 'progress' }, h('i'))));
}

function setProgress(p, frac, text) {
  $('.progress > i', p.el).style.width = `${Math.min(100, frac * 100).toFixed(1)}%`;
  $('.pstatus', p.el).textContent = text;
}

function markFailed(p, e) {
  p.el.classList.add('failed');
  $('.pmeta', p.el).textContent = '发送失败';
  setProgress(p, 1, e.message || String(e));
  $('.actions', p.el).replaceChildren(
    actBtn('重试', () => {
      p.el.classList.remove('failed');
      $('.pmeta', p.el).textContent = '加密发送中';
      $('.actions', p.el).replaceChildren(actBtn('取消', () => cancelUpload(p)));
      S.queue.push(p);
      pump();
    }),
    actBtn('移除', () => cancelUpload(p), 'danger'));
}

function cancelUpload(p) {
  p.cancelled = true;
  for (const x of p.xhrs) x.abort();
  if (p.id) api(`/api/uploads/${p.id}`, { method: 'DELETE' }).catch(() => {});
  if (!S.queue.includes(p) && !p.el.classList.contains('failed')) return; // pump removes it
  S.queue = S.queue.filter(q => q !== p);
  cleanupPending(p);
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

function putChunk(p, attempt, i, data, onprog) {
  return new Promise((resolve, reject) => {
    if (p.cancelled || attempt.aborted) { reject(new Error('已中止')); return; }
    const x = new XMLHttpRequest();
    p.xhrs.add(x);
    x.open('PUT', `/api/uploads/${p.id}/${i}`);
    x.setRequestHeader('X-Drop', '1');
    x.upload.onprogress = e => onprog(e.loaded);
    x.onload = () => {
      p.xhrs.delete(x);
      if (x.status >= 200 && x.status < 300) resolve();
      else reject(new HttpError(x.status, (() => { try { return JSON.parse(x.responseText).error; } catch { return x.statusText || `HTTP ${x.status}`; } })()));
    };
    x.onerror = () => { p.xhrs.delete(x); reject(new HttpError(0, '网络错误')); };
    x.onabort = () => { p.xhrs.delete(x); reject(new Error('已取消')); };
    x.send(data);
  });
}

async function withRetry(p, attempt, fn, tries = 6) {
  for (let k = 0; ; k++) {
    try { return await fn(); }
    catch (e) {
      const permanent = e.status >= 400 && e.status < 500 && ![408, 429].includes(e.status);
      if (p.cancelled || attempt.aborted || permanent || k >= tries - 1) throw e;
      await sleep(Math.min(15000, 1000 * 2 ** k));
    }
  }
}

// Thumbnails are made here, on the device, and uploaded encrypted.
async function makeThumb(file) {
  if (!/^image\//.test(file.type) || file.size > 60e6 || !('createImageBitmap' in window)) return null;
  try {
    const bmp = await createImageBitmap(file, { imageOrientation: 'from-image' });
    const s = Math.min(1, 640 / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * s));
    const hh = Math.max(1, Math.round(bmp.height * s));
    const cv = document.createElement('canvas');
    cv.width = w;
    cv.height = hh;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, w, hh);
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(bmp, 0, 0, w, hh);
    bmp.close();
    const blob = await new Promise(r => cv.toBlob(r, 'image/jpeg', 0.8));
    return blob ? { data: new Uint8Array(await blob.arrayBuffer()), w, h: hh } : null;
  } catch {
    return null;
  }
}

async function uploadFile(p) {
  const f = p.file;
  const CHUNK = S.cfg.chunkSize;
  const P = CHUNK - 16; // plaintext per chunk, so each encrypted chunk is exactly CHUNK
  const attempt = { aborted: false };
  if (!p.n) {
    p.n = Math.max(1, Math.ceil(f.size / P));
    p.base = crypto.getRandomValues(new Uint8Array(12));
  }
  const plainLen = i => Math.min(P, f.size - i * P);
  if (p.id) {
    try {
      p.done = new Set((await api(`/api/uploads/${p.id}`)).received);
    } catch (e) {
      if (e.status !== 404) throw e;
      p.id = null; // expired on the server: start over
    }
  }
  if (!p.id) {
    const r = await api('/api/uploads', { method: 'POST', json: { size: f.size + 16 * p.n } });
    if (r.chunks !== p.n || r.chunkSize !== CHUNK) throw new Error('服务器分块设置已变化，请刷新页面');
    p.id = r.id;
    p.done = new Set();
  }
  if (p.cancelled) throw new Error('已取消');

  const todo = [];
  for (let i = 0; i < p.n; i++) if (!p.done.has(i)) todo.push(i);
  let base = 0;
  for (const i of p.done) base += plainLen(i);
  const startBytes = base;
  const inflight = new Map();
  const t0 = performance.now();
  const update = () => {
    if (attempt.aborted || p.cancelled) return;
    let sent = base;
    for (const v of inflight.values()) sent += v;
    const secs = (performance.now() - t0) / 1000;
    const speed = secs > 0.5 ? (sent - startBytes) / secs : 0;
    setProgress(p, f.size ? sent / f.size : 1,
      `${fmtSize(sent)} / ${fmtSize(f.size)}${speed ? ` · ${fmtSize(speed)}/s` : ''}`);
  };
  update();

  let firstErr = null;
  const worker = async () => {
    while (todo.length && !attempt.aborted && !p.cancelled) {
      const i = todo.shift();
      const pl = plainLen(i);
      try {
        const plain = new Uint8Array(await f.slice(i * P, i * P + pl).arrayBuffer());
        if (attempt.aborted || p.cancelled) return;
        const ct = await C.encChunk(S.key, p.base, i, p.n, plain);
        await withRetry(p, attempt, () => putChunk(p, attempt, i, ct, n => { inflight.set(i, n * pl / ct.length); update(); }));
        inflight.delete(i);
        base += pl;
        p.done.add(i);
        update();
      } catch (e) {
        if (!firstErr) firstErr = e;
        attempt.aborted = true;
        for (const x of p.xhrs) x.abort();
        return;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(3, Math.max(1, todo.length)) }, worker));
  if (firstErr) throw firstErr;
  if (p.cancelled) throw new Error('已取消');

  setProgress(p, 1, '处理中…');
  if (p.thumb === undefined) p.thumb = await makeThumb(f);
  const meta = { name: f.name || `文件-${stamp()}`, mime: f.type || guessMime(f.name || ''), size: f.size, chunk: P, n: p.n, nonce: C.b64e(p.base) };
  if (p.thumb) { meta.w = p.thumb.w; meta.h = p.thumb.h; }
  const body = { meta: await C.sealText(S.key, 'meta', JSON.stringify(meta)) };
  if (p.thumb) body.thumb = C.b64e(await C.seal(S.key, 'thumb', p.thumb.data));
  const m = await withRetry(p, attempt, () => api(`/api/uploads/${p.id}/finish`, { method: 'POST', json: body }), 3);
  m.meta = meta;
  addMsg(m, true);
}

// ---------- Android share target ----------
function joinShare({ title = '', text = '', url = '' }, withFiles) {
  title = title.trim(); text = text.trim(); url = url.trim();
  let s = text;
  if (url && !s.includes(url)) s = s ? `${s}\n${url}` : url;
  if (title && !withFiles && !s.includes(title)) s = s ? `${title}\n${s}` : title;
  return s;
}

async function processShares() {
  if (location.search) history.replaceState(null, '', '/');
  let items = [];
  try { items = await C.takeShares(); } catch { return; }
  if (!items.length) return;
  // Any website can POST a form to /share, so shared content is only sent
  // after the user confirms it here.
  const texts = [], files = [];
  for (const it of items) {
    const f = it.files || [];
    const t = joinShare(it, f.length > 0);
    if (t) texts.push(t);
    files.push(...f);
  }
  const parts = [];
  if (texts.length) parts.push(`文字“${texts.join(' / ').slice(0, 60)}${texts.join(' / ').length > 60 ? '…' : ''}”`);
  if (files.length) parts.push(`${files.length} 个文件（${files.slice(0, 3).map(f => C.cleanName(f.name)).join('、')}${files.length > 3 ? ' 等' : ''}，${fmtSize(files.reduce((a, f) => a + f.size, 0))}）`);
  $('#shareText').textContent = '收到分享：' + parts.join('，');
  $('#shareBar').hidden = false;
  $('#shareSend').onclick = async () => {
    $('#shareBar').hidden = true;
    for (const t of texts) await sendText(t);
    if (files.length) enqueue(files);
  };
  $('#shareDrop').onclick = () => { $('#shareBar').hidden = true; toast('已丢弃'); };
}

const RELOAD_GUARD_KEY = 'drop.autoReloadedBuild';

function isPageIdle() {
  if (S.uploading || S.queue.length > 0 || $('#pending').children.length > 0) return false;
  if ($('#input').value.trim()) return false;
  if ($('#settings').open || $('#lightbox').open) return false;
  if (!$('#shareBar').hidden) return false;
  if ($$('#msgs video, #msgs audio').some(el => !el.paused && !el.ended)) return false;
  return true;
}

function updateServiceWorker() {
  if (!('serviceWorker' in navigator)) return Promise.resolve();
  const p = S.swReg
    ? S.swReg.update()
    : navigator.serviceWorker.getRegistration().then(r => (r ? r.update() : undefined));
  return Promise.resolve(p).catch(() => {});
}

function showUpdateBar() {
  if ($('#app').hidden) return;
  $('#updateBar').hidden = false;
}

function onServerBuild(build) {
  if (!build) return;
  if (!S.pageBuild) { S.pageBuild = build; return; }
  if (build === S.pageBuild || S.pendingBuild === build) return;
  S.pendingBuild = build;
  const swUp = updateServiceWorker();
  let alreadyReloaded = false;
  try { alreadyReloaded = sessionStorage.getItem(RELOAD_GUARD_KEY) === build; } catch { /* ignore */ }
  if (!alreadyReloaded && !$('#app').hidden && isPageIdle()) {
    try { sessionStorage.setItem(RELOAD_GUARD_KEY, build); } catch { /* ignore */ }
    Promise.race([swUp, sleep(1500)]).then(() => {
      if (isPageIdle()) location.reload();
      else showUpdateBar();
    });
    return;
  }
  showUpdateBar();
}

$('#updateNow').addEventListener('click', () => {
  $('#updateNow').disabled = true;
  Promise.race([updateServiceWorker(), sleep(1500)]).then(() => location.reload());
});
$('#updateLater').addEventListener('click', () => { $('#updateBar').hidden = true; });

function registerSW() {
  if (!('serviceWorker' in navigator)) return;
  navigator.serviceWorker.register('/sw.js').then(reg => { S.swReg = reg; }).catch(() => {});
}
// Once the service worker takes control, files can stream (video etc.).
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!S.key) return;
    S.nodes.clear();
    renderAll();
  });
}

// ---------- settings ----------
function sessionRow(s, current) {
  const isCur = s.id === current;
  const main = h('div', { class: 'sess-main' });
  const btns = h('div', { class: 'sess-btns' });
  const row = h('div', { class: 'sess' }, main, btns);

  function renderView() {
    main.replaceChildren(
      h('div', { class: 'sess-name' },
        h('span', { text: s.name }),
        isCur ? h('span', { class: 'tag', text: '本机' }) : null,
        h('span', { class: 'tag dim', text: s.kind === 'cli' ? '命令行' : '网页' })),
      h('div', { class: 'sess-sub', text: `${uaSummary(s.ua)} · ${s.ip || '未知 IP'} · ${ago(s.lastSeen)}活动` }));
    btns.replaceChildren(...[
      h('button', { class: 'small-btn', type: 'button', text: '改名', onclick: renderEdit }),
      isCur ? null : confirmBtn('退出', async () => {
        try { await api(`/api/sessions/${s.id}`, { method: 'DELETE' }); toast(`已让“${s.name}”退出`); }
        catch (e) { toast('操作失败：' + e.message); }
        loadSessions();
      }, 'small-btn danger'),
    ].filter(Boolean)); // replaceChildren would render null as the text "null"
  }

  function renderEdit() {
    const inp = h('input', { type: 'text', maxlength: 32, value: s.name });
    const save = async () => {
      const v = inp.value.trim().slice(0, 32);
      if (!v) return;
      try {
        await api(`/api/sessions/${s.id}`, { method: 'PATCH', json: { name: v } });
        s.name = v;
        if (isCur) {
          S.device = v;
          $('#deviceName').value = v;
          localStorage.setItem('drop.device', v);
        }
        toast(`已改名为“${v}”`);
        renderView();
      } catch (e) {
        toast('改名失败：' + e.message);
      }
    };
    inp.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); save(); }
      else if (e.key === 'Escape') { e.preventDefault(); renderView(); }
    });
    main.replaceChildren(h('div', { class: 'sess-edit' }, inp));
    btns.replaceChildren(
      h('button', { class: 'small-btn send-sm', type: 'button', text: '保存', onclick: save }),
      h('button', { class: 'small-btn', type: 'button', text: '取消', onclick: renderView }));
    inp.focus();
    inp.select();
  }

  renderView();
  return row;
}

async function loadSessions() {
  const box = $('#sessions');
  const zone = $('#revokeZone');
  try {
    const { sessions, current } = await api('/api/sessions');
    box.replaceChildren(...sessions.map(s => sessionRow(s, current)));
    const otherCount = sessions.filter(s => s.id !== current).length;
    if (otherCount > 0) {
      zone.replaceChildren(confirmBtn('退出其他所有设备', async () => {
        try {
          const r = await api('/api/sessions/revoke-others', { method: 'POST' });
          toast(`已让 ${r.signedOut} 台设备退出`);
          loadSessions();
        } catch (e) { toast('操作失败：' + e.message); }
      }, 'danger', `确认退出其他 ${otherCount} 台设备`));
    } else {
      zone.replaceChildren();
    }
  } catch (e) {
    box.textContent = '读取失败：' + e.message;
  }
}

function cliHelp() {
  const o = location.origin;
  return [
    '# macOS（Apple 芯片；Intel 芯片把 arm64 换成 amd64）',
    `curl -fLo /usr/local/bin/drop ${o}/dl/drop-darwin-arm64 && chmod +x /usr/local/bin/drop`,
    '',
    '# Windows（PowerShell）',
    `curl.exe -fLo $HOME\\drop.exe ${o}/dl/drop-windows-amd64.exe`,
    '',
    '# 第一次使用：用同一个密码登录（只需一次）',
    `drop login ${o}`,
    '',
    'drop 文件1 文件2     # 加密发送文件',
    'drop -t "一段文字"   # 发送文字',
    'drop -c              # 发送剪贴板',
    'drop -p              # 取最新一条文字并复制',
    'drop -g 3            # 下载最新 3 个文件到当前目录',
    'drop logout          # 退出并删除本机保存的密钥',
  ].join('\n');
}

$('#copyCli').addEventListener('click', () => copyText($('#cliHelp').textContent, '已复制命令行说明'));

$('#settingsBtn').addEventListener('click', async () => {
  $('#deviceName').value = S.device;
  $('#cliHelp').textContent = cliHelp();
  applyTheme(currentTheme());
  $('#settings').showModal();
  loadSessions();
  try {
    const st = await api('/api/stats');
    const ttl = st.fileTTLDays > 0 ? `文件保留 ${st.fileTTLDays} 天（点“永久保留”可免清理）` : '文件永久保留';
    const freeStr = st.diskFree >= 0 ? `服务器剩余 ${fmtSize(st.diskFree)}。` : '';
    $('#stats').textContent = `${st.texts} 条文字，${st.files} 个文件，共 ${fmtSize(st.bytes)}。${freeStr}${ttl}；单个文件上限 ${fmtSize(st.maxFile)}。`;
    const meter = $('#statsMeter');
    if (st.diskFree >= 0) {
      const usableFree = Math.max(0, st.diskFree - st.minFree);
      const pool = st.bytes + usableFree;
      const pct = pool > 0 ? Math.min(100, (st.bytes / pool) * 100) : 100;
      const fill = $('#statsFill');
      fill.style.width = `${Math.max(pct, st.bytes > 0 ? 2 : 0).toFixed(1)}%`;
      fill.className = pct > 90 ? 'crit' : pct > 75 ? 'warn' : '';
      $('#statsMeta').textContent = `已用 ${fmtSize(st.bytes)} · 可上传余量 ${fmtSize(usableFree)}（保留安全水位 ${fmtSize(st.minFree)}）`;
      meter.hidden = false;
    } else {
      meter.hidden = true;
    }
  } catch (e) { $('#stats').textContent = '读取失败：' + e.message; }
});

$('#saveDevice').addEventListener('click', async () => {
  const v = $('#deviceName').value.trim().slice(0, 32);
  if (!v) return;
  try {
    await api(`/api/sessions/${S.sid}`, { method: 'PATCH', json: { name: v } });
    S.device = v;
    localStorage.setItem('drop.device', v);
    loadSessions();
    toast('已保存，之后发的消息会用这个名字');
  } catch (e) { toast('保存失败：' + e.message); }
});

$('#pwForm').addEventListener('submit', async e => {
  e.preventDefault();
  const cur = $('#pwCur').value, n1 = $('#pwNew').value, n2 = $('#pwNew2').value;
  const msg = $('#pwMsg');
  msg.textContent = '';
  if (n1.length < 10) { msg.textContent = '新密码至少 10 个字符，越长越好'; return; }
  if (n1 !== n2) { msg.textContent = '两次输入的新密码不一致'; return; }
  if (n1 === cur) { msg.textContent = '新密码和当前密码一样'; return; }
  const btn = $('#pwBtn');
  btn.disabled = true;
  msg.textContent = '正在计算，需要几秒…';
  try {
    const acc = await api('/api/account');
    const old = await C.deriveKeys(cur, acc.salt, acc.iter);
    // Verify the current password locally first: the old kek must open the data key.
    try { await C.unwrapKey(old.kek, acc.wrapped); } catch { msg.textContent = '当前密码不对'; return; }
    const salt = C.b64e(crypto.getRandomValues(new Uint8Array(16)));
    const fresh = await C.deriveKeys(n1, salt, C.ITER);
    const r = await api('/api/password', { method: 'POST', json: {
      auth: old.auth, newAuth: fresh.auth, salt, iter: C.ITER, wrapped: await C.rewrap(old.kek, fresh.kek, acc.wrapped),
    } });
    resetPasswordFields(['pwCur', 'pwNew', 'pwNew2']);
    msg.textContent = r.signedOut ? `已修改。其他 ${r.signedOut} 台设备已退出，需要用新密码重新登录。` : '已修改。';
    loadSessions();
  } catch (x) {
    msg.textContent = x.message || String(x);
  } finally {
    btn.disabled = false;
  }
});

$('#logout').addEventListener('click', async () => {
  await api('/api/logout', { method: 'POST' }).catch(() => {});
  $('#settings').close();
  showLogin();
});

boot();
