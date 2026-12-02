'use strict';
// End-to-end encryption shared by the page and the service worker
// (importScripts). The Go CLI (cmd/drop/crypto.go) implements the same format.
//
// Keys:     one password, two keys (see account.go on the server):
//           master = PBKDF2-HMAC-SHA256(password, salt, iter)
//           auth   = HKDF(master, "drop-auth")  sent to log in
//           kek    = HKDF(master, "drop-enc")   stays here; unwraps the data key
//           All content is encrypted with the random data key (AES-256-GCM).
// Envelope: 0x01 | 12-byte random nonce | ciphertext+tag, AAD = purpose
//           ("text", "meta", "thumb", "check"); sent as base64.
// Files:    plaintext split into chunks of P = serverChunk - 16 bytes so each
//           encrypted chunk is exactly one upload chunk. Chunk i uses
//           nonce = base nonce with its last 4 bytes XOR i, and
//           AAD = "chunk:<i>:<n>" so chunks can't be reordered or dropped.
const DropCrypto = (() => {
  const te = new TextEncoder();
  const td = new TextDecoder();
  const ITER = 600000;
  const MIN_ITER = 100000;
  const MAX_ITER = 10000000;

  const b64e = u8 => {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

  // deriveKeys returns the login key (base64, for the server) and the
  // key-encryption key (non-extractable, never sent anywhere).
  async function deriveKeys(password, saltB64, iter) {
    if (!Number.isInteger(iter) || iter < MIN_ITER || iter > MAX_ITER) {
      throw new Error('服务器返回的加密参数异常');
    }
    const salt = b64d(saltB64);
    if (salt.length !== 16) throw new Error('服务器返回的 salt 异常');
    const base = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveBits']);
    const master = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, 256));
    try {
      const hk = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
      const sub = info => crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode(info) }, hk, 256);
      const auth = b64e(new Uint8Array(await sub('drop-auth')));
      const kek = await crypto.subtle.importKey('raw', await sub('drop-enc'), 'AES-GCM', false, ['encrypt', 'decrypt']);
      return { auth, kek };
    } finally {
      master.fill(0);
    }
  }

  // unwrapKey turns the wrapped data key into a non-extractable CryptoKey.
  async function unwrapKey(kek, wrappedB64) {
    const raw = await open(kek, 'wrap', b64d(wrappedB64));
    try {
      return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    } finally {
      raw.fill(0);
    }
  }

  // rewrap re-seals the data key under a new kek (password change).
  async function rewrap(oldKek, newKek, wrappedB64) {
    const raw = await open(oldKek, 'wrap', b64d(wrappedB64));
    try {
      return b64e(await seal(newKek, 'wrap', raw));
    } finally {
      raw.fill(0);
    }
  }

  async function seal(key, purpose, data) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(purpose) }, key, data));
    const out = new Uint8Array(13 + ct.length);
    out[0] = 1;
    out.set(iv, 1);
    out.set(ct, 13);
    return out;
  }

  async function open(key, purpose, data) {
    const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (u8.length < 29 || u8[0] !== 1) throw new Error('bad envelope');
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: u8.subarray(1, 13), additionalData: te.encode(purpose) }, key, u8.subarray(13)));
  }

  const sealText = async (key, purpose, str) => b64e(await seal(key, purpose, te.encode(str)));
  const openText = async (key, purpose, b64) => td.decode(await open(key, purpose, b64d(b64)));

  function chunkIV(base, i) {
    const iv = base.slice();
    const v = new DataView(iv.buffer);
    v.setUint32(8, (v.getUint32(8) ^ i) >>> 0);
    return iv;
  }
  const chunkAAD = (i, n) => te.encode(`chunk:${i}:${n}`);
  const encChunk = async (key, base, i, n, plain) =>
    new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: chunkIV(base, i), additionalData: chunkAAD(i, n) }, key, plain));
  const decChunk = async (key, base, i, n, ct) =>
    new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: chunkIV(base, i), additionalData: chunkAAD(i, n) }, key, ct));

  // ---- IndexedDB: 'keys' holds this device's (non-extractable) key,
  // 'shares' stashes Android shares until the page encrypts them.
  function db() {
    return new Promise((resolve, reject) => {
      const r = indexedDB.open('drop', 2);
      r.onupgradeneeded = () => {
        const d = r.result;
        if (!d.objectStoreNames.contains('shares')) d.createObjectStore('shares', { autoIncrement: true });
        if (!d.objectStoreNames.contains('keys')) d.createObjectStore('keys');
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }
  async function idb(store, mode, op) {
    const d = await db();
    try {
      return await new Promise((resolve, reject) => {
        const t = d.transaction(store, mode);
        const req = op(t.objectStore(store));
        let val;
        if (req) req.onsuccess = () => { val = req.result; };
        t.oncomplete = () => resolve(val);
        t.onerror = () => reject(t.error);
        t.onabort = () => reject(t.error);
      });
    } finally {
      d.close();
    }
  }
  const saveKey = (key, sid) => idb('keys', 'readwrite', s => s.put({ key, sid }, 'main'));
  const loadKey = () => idb('keys', 'readonly', s => s.get('main'));
  const clearKey = () => idb('keys', 'readwrite', s => s.delete('main'));
  const stashShare = item => idb('shares', 'readwrite', s => s.add(item));
  async function takeShares() {
    const d = await db();
    try {
      return await new Promise((resolve, reject) => {
        const t = d.transaction('shares', 'readwrite');
        const items = [];
        t.objectStore('shares').openCursor().onsuccess = e => {
          const c = e.target.result;
          if (c) { items.push(c.value); c.delete(); c.continue(); }
        };
        t.oncomplete = () => resolve(items);
        t.onerror = () => reject(t.error);
      });
    } finally {
      d.close();
    }
  }

  // Types a browser may render in place. Anything else is served as a
  // download so a decrypted HTML/SVG file can never run on this origin.
  const INLINE = new Set([
    'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif', 'image/bmp',
    'video/mp4', 'video/webm', 'audio/mpeg', 'audio/ogg', 'audio/wav', 'audio/mp4',
    'audio/aac', 'audio/flac', 'audio/webm', 'application/pdf', 'text/plain',
  ]);

  // Strip control and bidi-override characters and path separators.
  function cleanName(name) {
    const s = String(name || '').replace(/[\u0000-\u001f\u007f-\u009f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '')
      .replace(/[\\/]/g, '_').trim().slice(0, 180);
    return s && s !== '.' && s !== '..' ? s : 'file';
  }

  function validateMeta(meta, cipherSize) {
    if (!meta || typeof meta !== 'object') return false;
    const { size, chunk, n, nonce } = meta;
    if (!Number.isSafeInteger(size) || size < 0) return false;
    if (!Number.isSafeInteger(chunk) || chunk <= 0 || chunk > (256 << 20)) return false;
    if (!Number.isSafeInteger(n) || n < 1) return false;
    if (n !== Math.max(1, Math.ceil(size / chunk))) return false;
    if (typeof cipherSize === 'number' && cipherSize !== size + 16 * n) return false;
    try {
      if (b64d(nonce).length !== 12) return false;
    } catch {
      return false;
    }
    return true;
  }

  return {
    ITER, MIN_ITER, MAX_ITER, b64e, b64d, deriveKeys, unwrapKey, rewrap, seal, open, sealText, openText, encChunk, decChunk,
    saveKey, loadKey, clearKey, stashShare, takeShares, INLINE, cleanName, validateMeta,
  };
})();
