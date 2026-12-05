'use strict';
// Service worker:
//  1. receives Android shares and stashes them on the device, so the page can
//     encrypt them before anything is uploaded;
//  2. serves /dec/<message id>/<name>: it fetches the encrypted chunks and
//     decrypts them on the fly, with Range support, so big downloads stream to
//     disk and videos can play and seek without loading the whole file.
importScripts('/shared.js');
const C = DropCrypto;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin) return;
  if (e.request.method === 'POST' && url.pathname === '/share') {
    e.respondWith(receiveShare(e.request));
    return;
  }
  const m = e.request.method === 'GET' && /^\/dec\/(\d+)(?:\/|$)/.exec(url.pathname);
  if (m) e.respondWith(serveDecrypted(e.request, Number(m[1]), url.searchParams.has('dl')));
});

async function receiveShare(req) {
  try {
    const fd = await req.formData();
    const str = k => (typeof fd.get(k) === 'string' ? fd.get(k) : '');
    await C.stashShare({
      title: str('title'),
      text: str('text'),
      url: str('url'),
      files: fd.getAll('files').filter(f => f && typeof f !== 'string'),
      at: Date.now(),
    });
    return Response.redirect('/?shared=1', 303);
  } catch (err) {
    console.error('share failed', err);
    return Response.redirect('/?share_failed=1', 303);
  }
}

const MAX_META_CACHE = 200;
const metaCache = new Map();
let cachedSid = null;

function syncCacheSession(sid) {
  if (sid !== cachedSid) {
    metaCache.clear();
    cachedSid = sid || null;
  }
}

async function fileInfo(id, key) {
  if (metaCache.has(id)) {
    const val = metaCache.get(id);
    metaCache.delete(id);
    metaCache.set(id, val);
    return val;
  }
  const r = await fetch(`/api/messages/${id}`, { credentials: 'same-origin' });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const m = await r.json();
  if (m.kind !== 'file' || !m.file) throw new Error('not a file');
  const meta = JSON.parse(await C.openText(key, 'meta', m.file.meta));
  if (!C.validateMeta(meta, m.file.size)) throw new Error('文件元数据异常');
  const info = { blob: m.file.key, meta };
  if (metaCache.size >= MAX_META_CACHE) {
    const oldest = metaCache.keys().next().value;
    if (oldest !== undefined) metaCache.delete(oldest);
  }
  metaCache.set(id, info);
  return info;
}

const plain = (status, text) => new Response(text, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });

function contentDisposition(inline, rawName) {
  const name = C.cleanName(rawName);
  const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_') || 'file';
  const rfc5987 = encodeURIComponent(name).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return `${inline ? 'inline' : 'attachment'}; filename="${ascii}"; filename*=UTF-8''${rfc5987}`;
}

async function serveDecrypted(req, id, download) {
  let rec;
  try { rec = await C.loadKey(); } catch { rec = null; }
  if (!rec || !rec.key) {
    syncCacheSession(null);
    return plain(403, '这台设备还没有登录，请先打开 Drop 输入密码。');
  }
  syncCacheSession(rec.sid);
  const key = rec.key;
  let info;
  try { info = await fileInfo(id, key); } catch (err) { return plain(404, '找不到文件或无法解密：' + err.message); }
  const { blob, meta } = info;
  const size = meta.size, P = meta.chunk, n = meta.n, CS = P + 16;
  const base = C.b64d(meta.nonce);

  let start = 0, end = size - 1, status = 200;
  const range = /^bytes=(\d*)-(\d*)$/.exec((req.headers.get('Range') || '').trim());
  if (range && size > 0 && (range[1] !== '' || range[2] !== '')) {
    if (range[1] === '') {
      start = Math.max(0, size - Number(range[2]));
    } else {
      start = Number(range[1]);
      if (range[2] !== '') end = Math.min(Number(range[2]), size - 1);
    }
    if (start > end || start >= size) {
      return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${size}` } });
    }
    status = 206;
  }

  const inline = !download && C.INLINE.has(meta.mime);
  const headers = new Headers({
    'Content-Type': inline ? (meta.mime === 'text/plain' ? 'text/plain; charset=utf-8' : meta.mime) : 'application/octet-stream',
    'Content-Disposition': contentDisposition(inline, meta.name),
    'Content-Length': String(size === 0 ? 0 : end - start + 1),
    'Accept-Ranges': 'bytes',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  if (meta.mime !== 'application/pdf') {
    headers.set('Content-Security-Policy', "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; sandbox");
  }
  if (status === 206) headers.set('Content-Range', `bytes ${start}-${end}/${size}`);
  if (size === 0) return new Response(new Uint8Array(0), { status: 200, headers });

  let pos = start;
  const body = new ReadableStream({
    async pull(ctrl) {
      if (pos > end) { ctrl.close(); return; }
      const i = Math.floor(pos / P);
      const plainLen = Math.min(P, size - i * P);
      const cs = i * CS;
      const r = await fetch(`/f/${blob}/x`, { credentials: 'same-origin', headers: { Range: `bytes=${cs}-${cs + plainLen + 15}` } });
      if (r.status !== 206 && r.status !== 200) { ctrl.error(new Error(`HTTP ${r.status}`)); return; }
      let ct = new Uint8Array(await r.arrayBuffer());
      if (r.status === 200) ct = ct.subarray(cs, cs + plainLen + 16); // Range ignored
      let pt;
      try { pt = await C.decChunk(key, base, i, n, ct); } catch { ctrl.error(new Error('解密失败')); return; }
      const from = pos - i * P;
      const to = Math.min(plainLen, end - i * P + 1);
      ctrl.enqueue(pt.subarray(from, to));
      pos = i * P + to;
    },
  }, { highWaterMark: 1 });
  return new Response(body, { status, headers });
}
