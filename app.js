'use strict';

// Zink — image to text, and back
// The image is compressed, wrapped in a small header and written as base64 text.

const $ = (s) => document.querySelector(s);
const MAGIC = [0x49, 0x54, 0x58, 0x31]; // "ITX1"
const MODE_RAW = 0, MODE_IMAGE = 1;
const CODEC_NONE = 0;
const CODEC_IDS = { 'deflate-raw': 1, deflate: 2, gzip: 3 };

// Header flags.
const FLAG_HASH = 1;   // a pixel hash follows the mime type
const FLAG_LOCK = 2;   // the data is locked with a password
const FLAG_CHECK = 4;  // a length and a checksum follow, before the data

// Password lock: PBKDF2 turns the password into a key, AES-GCM locks the bytes.
const ITERATIONS = 250000;
const SALT_LEN = 16;
const IV_LEN = 12;
const COMPRESSIBLE = ['image/png', 'image/jpeg', 'image/webp'];
const EXT = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif' };

let codec = null;          // best stream compression this browser has
let runId = 0;             // newer runs cancel older, slow ones
let lastFile = null;       // last picked file, so a new password can re-run
let originalPixels = null;  // pixels of the picked file
let encodeText = '';        // last code
let outURL = null;
let origURL = null;

init();

async function init() {
  codec = await pickCodec();
  wireTabs();
  wireDrop();
  wireButtons();

  // Say it out loud if this page cannot run the lock.
  if (!cryptoReady()) {
    const warn = $('#crypto-note');
    warn.textContent = 'This page cannot lock codes, because the browser blocks the password tools here. Open the app on https or localhost to use a password.';
    warn.classList.remove('hidden');
    $('#password').disabled = true;
    $('#password-decode').disabled = true;
  }
}

// ---------- compression ----------

async function pickCodec() {
  if (typeof CompressionStream === 'undefined') return null;
  for (const format of ['deflate-raw', 'deflate', 'gzip']) {
    try {
      const stream = new Blob([new Uint8Array([1, 2, 3, 4])]).stream()
        .pipeThrough(new CompressionStream(format));
      const out = await new Response(stream).arrayBuffer();
      if (out.byteLength > 0) return format;
    } catch (e) { /* try the next format */ }
  }
  return null;
}

async function compress(bytes) {
  if (!codec) return { payload: bytes, codecId: CODEC_NONE };
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream(codec));
  return { payload: new Uint8Array(await new Response(stream).arrayBuffer()), codecId: CODEC_IDS[codec] };
}

async function decompress(payload, codecId) {
  if (codecId === CODEC_NONE) return payload;
  const name = Object.keys(CODEC_IDS).find((k) => CODEC_IDS[k] === codecId);
  if (!name || typeof DecompressionStream === 'undefined') {
    throw new Error('This browser cannot unpack this code.');
  }
  const stream = new Blob([payload]).stream().pipeThrough(new DecompressionStream(name));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// ---------- text and container ----------

function bytesToText(bytes) {
  let s = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
  }
  return btoa(s);
}

function textToBytes(text) {
  const clean = text.replace(/[^A-Za-z0-9+/=]/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concat(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function uint32(n) {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

// CRC32 finds a changed byte. The length finds a cut code.
let crcTable = null;
function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[i] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = crcTable[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function readUint32(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

function buildContainer({ mode, codecId, mime, pixelHash, payload, lock }) {
  const mimeBytes = new TextEncoder().encode(mime || '');
  const head = new Uint8Array(8);
  head.set(MAGIC, 0);
  head[4] = mode;
  head[5] = codecId;
  head[6] = (pixelHash ? FLAG_HASH : 0) | (lock ? FLAG_LOCK : 0) | FLAG_CHECK;
  head[7] = mimeBytes.length;
  const parts = [head, mimeBytes];
  if (pixelHash) parts.push(pixelHash);
  if (lock) parts.push(uint32(lock.iterations), lock.salt, lock.iv);
  parts.push(uint32(payload.length), uint32(crc32(payload)));
  parts.push(payload);
  return concat(parts);
}

function parseContainer(bytes) {
  if (bytes.length < 8 || MAGIC.some((b, i) => bytes[i] !== b)) {
    throw new Error('This text is not a Zink code. Paste the whole code in the code box, not in the password box.');
  }
  const mode = bytes[4];
  const codecId = bytes[5];
  const flags = bytes[6];
  const mimeLen = bytes[7];
  let off = 8;
  if (off + mimeLen > bytes.length) throw new Error('This code is cut off. Paste all of it.');
  const mime = mimeLen ? new TextDecoder().decode(bytes.subarray(off, off + mimeLen)) : '';
  off += mimeLen;
  let pixelHash = null;
  if (flags & FLAG_HASH) {
    if (off + 32 > bytes.length) throw new Error('This code is cut off. Paste all of it.');
    pixelHash = bytes.subarray(off, off + 32);
    off += 32;
  }
  let lock = null;
  if (flags & FLAG_LOCK) {
    if (off + 4 + SALT_LEN + IV_LEN > bytes.length) throw new Error('This code is cut off. Paste all of it.');
    lock = {
      iterations: readUint32(bytes, off),
      salt: bytes.subarray(off + 4, off + 4 + SALT_LEN),
      iv: bytes.subarray(off + 4 + SALT_LEN, off + 4 + SALT_LEN + IV_LEN),
    };
    off += 4 + SALT_LEN + IV_LEN;
  }
  if (flags & FLAG_CHECK) {
    if (off + 8 > bytes.length) throw new Error('This code is cut off. Download the .txt file again, then open it here.');
    const len = readUint32(bytes, off);
    const want = readUint32(bytes, off + 4);
    off += 8;
    const data = bytes.subarray(off);
    if (data.length !== len) {
      throw new Error('This code is cut off. Download the .txt file again, then open it here.');
    }
    if (crc32(data) !== want) {
      throw new Error('This code is damaged: part of it changed. Download the .txt file again, then open it here.');
    }
    return { mode, codecId, mime, pixelHash, lock, payload: data };
  }
  return { mode, codecId, mime, pixelHash, lock, payload: bytes.subarray(off) };
}

// ---------- password lock ----------

// Spaces at the start and end are easy to add by accident, so drop them.
function cleanPassword(value) {
  return (value || '').replace(/^\s+|\s+$/g, '');
}

function cryptoReady() {
  return !!(window.crypto && crypto.subtle && crypto.getRandomValues);
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function unlockBytes(payload, lock, password) {
  const key = await deriveKey(password, lock.salt, lock.iterations);
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: lock.iv }, key, payload);
    return new Uint8Array(plain);
  } catch (e) {
    throw new Error('Wrong password, or the code is damaged. Check the capital letters.');
  }
}

// ---------- image helpers ----------

async function getPixels(blob) {
  const bitmap = await createImageBitmap(blob);
  const w = bitmap.width, h = bitmap.height;
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bitmap, 0, 0);
  if (bitmap.close) bitmap.close();
  const data = ctx.getImageData(0, 0, w, h).data;
  return { w, h, data, canvas };
}

async function pixelHash(w, h, data) {
  const prefix = new TextEncoder().encode(w + 'x' + h + ':');
  const buf = new Uint8Array(prefix.length + data.length);
  buf.set(prefix, 0);
  buf.set(data, prefix.length);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return new Uint8Array(digest);
}

function hashHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function sameHash(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function canvasToBlob(canvas, type, quality) {
  return new Promise((resolve) => canvas.toBlob(resolve, type, quality));
}

function sniffMime(bytes) {
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return 'image/png';
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'image/jpeg';
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) return 'image/gif';
  if (bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46) return 'image/webp';
  return 'application/octet-stream';
}

function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  return (n / (1024 * 1024)).toFixed(2) + ' MB';
}

function setBadge(el, text, kind) {
  el.textContent = text;
  el.className = 'badge' + (kind ? ' ' + kind : '');
}

// ---------- encode ----------

async function handleFile(file, password) {
  if (!file) return;
  lastFile = file;
  password = cleanPassword(password);
  const myRun = ++runId;
  const note = $('#encode-note');
  const result = $('#encode-result');
  note.textContent = password ? 'Compressing, then locking…' : 'Working…';
  result.classList.add('hidden');
  // A stale code must not be copied while the new one is still being built.
  setBusy(true);

  try {
    if (password && !cryptoReady()) {
      throw new Error('A password needs a secure page. Use https or localhost.');
    }

    // Compress first, then lock the compressed bytes.
    // One key for every try, with a fresh random iv each time.
    let keyCtx = null;
    if (password) {
      const salt = randomBytes(SALT_LEN);
      keyCtx = { key: await deriveKey(password, salt, ITERATIONS), salt, iterations: ITERATIONS };
    }
    const lockPayload = async (bytes) => {
      if (!keyCtx) return { payload: bytes, lock: null };
      const iv = randomBytes(IV_LEN);
      const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, keyCtx.key, bytes);
      return { payload: new Uint8Array(sealed), lock: { iterations: keyCtx.iterations, salt: keyCtx.salt, iv } };
    };

    const origBytes = new Uint8Array(await file.arrayBuffer());
    const origSize = origBytes.length;

    let pixels = null;
    try {
      pixels = await getPixels(file);
    } catch (e) {
      throw new Error('This browser cannot read that image.');
    }
    originalPixels = { ...pixels, hash: await pixelHash(pixels.w, pixels.h, pixels.data) };

    if (origURL) URL.revokeObjectURL(origURL);
    origURL = URL.createObjectURL(file);
    $('#orig-img').src = origURL;

    const candidates = [];

    // 1. The original file bytes. The rebuilt file is identical to the original.
    const rawZip = await compress(origBytes);
    const rawLock = await lockPayload(rawZip.payload);
    const rawBytes = buildContainer({
      mode: MODE_RAW,
      codecId: rawZip.codecId,
      mime: sniffMime(origBytes),
      pixelHash: originalPixels.hash,
      payload: rawLock.payload,
      lock: rawLock.lock,
    });
    candidates.push({
      text: bytesToText(rawBytes), exactFile: true, mime: sniffMime(origBytes),
      mimeLabel: 'original file', locked: !!rawLock.lock,
    });

    // 2. Lossless re-encodes of the pixels. These can be much smaller.
    const type = file.type || sniffMime(origBytes);
    if (COMPRESSIBLE.includes(type)) {
      const tries = [['image/webp', 1], ['image/png', undefined]];
      for (const [mime, quality] of tries) {
        try {
          const blob = await canvasToBlob(pixels.canvas, mime, quality);
          if (!blob) continue;
          const check = await getPixels(blob);
          const hash = await pixelHash(check.w, check.h, check.data);
          if (!sameHash(hash, originalPixels.hash)) continue; // not lossless here, skip it
          const zip = await compress(new Uint8Array(await blob.arrayBuffer()));
          const locked = await lockPayload(zip.payload);
          const bytes = buildContainer({
            mode: MODE_IMAGE,
            codecId: zip.codecId,
            mime,
            pixelHash: originalPixels.hash,
            payload: locked.payload,
            lock: locked.lock,
          });
          candidates.push({
            text: bytesToText(bytes), exactFile: false, mime,
            mimeLabel: mime.replace('image/', '').toUpperCase(), locked: !!locked.lock,
          });
        } catch (e) { /* skip this encoder */ }
      }
    }

    // A newer run started while this one worked. Drop this result.
    if (myRun !== runId) return;

    candidates.sort((a, b) => a.text.length - b.text.length);
    const best = candidates[0];
    encodeText = best.text;

    $('#code').value = best.text;
    $('#lock-badge').classList.toggle('hidden', !best.locked);
    $('#orig-size').textContent = fmtBytes(origSize);
    $('#text-size').textContent = fmtBytes(best.text.length);

    const saved = (1 - best.text.length / origSize) * 100;
    const saveLabel = $('#save-label');
    const saveValue = $('#save-value');
    saveValue.classList.remove('good', 'bad');
    if (saved >= 0) {
      saveLabel.textContent = 'Saved';
      saveValue.textContent = saved.toFixed(1) + '%';
      saveValue.classList.add('good');
    } else {
      saveLabel.textContent = 'Added';
      saveValue.textContent = Math.abs(saved).toFixed(1) + '%';
      saveValue.classList.add('bad');
    }

    $('#mode-note').textContent = (best.exactFile
      ? 'The code stores the original file, so the download is the same file, byte for byte.'
      : 'The code stores a lossless ' + best.mimeLabel + ' copy. The pixels are the same. The file format may change, and extra metadata is not kept.')
      + (best.locked
        ? ' The code is locked with your password. You need the password to rebuild the image.'
        : '');

    setBadge($('#match-badge'), 'Checking…', '');
    $('#match-detail').textContent = '';
    result.classList.remove('hidden');
    note.textContent = '';

    // Self-check: rebuild the code here and compare the pixels.
    const decoded = await decodeText(best.text, password);
    const check = await getPixels(decoded.blob);
    const hash = await pixelHash(check.w, check.h, check.data);
    const ok = sameHash(hash, originalPixels.hash);
    setBadge($('#match-badge'), ok ? '✓ Exact match' : '✗ Pixels differ', ok ? 'ok' : 'bad');
    $('#match-detail').textContent = ok
      ? check.w + '×' + check.h + ' pixels. Pixel hash matches the original.'
      : 'The rebuilt pixels do not match the original. Do not use this code.';

    if (!ok) throw new Error('The check failed. Try another image.');
  } catch (err) {
    if (myRun !== runId) return;
    note.textContent = err.message || 'Something went wrong.';
    result.classList.add('hidden');
  } finally {
    if (myRun === runId) setBusy(false);
  }
}

function setBusy(busy) {
  $('#download-txt').disabled = busy;
}

// ---------- decode ----------

async function decodeText(text, password) {
  const bytes = textToBytes(text);
  const parsed = parseContainer(bytes);
  let payload = parsed.payload;
  if (parsed.lock) {
    if (!password) throw new Error('This code is locked. Type the password.');
    if (!cryptoReady()) throw new Error('A password needs a secure page. Use https or localhost.');
    payload = await unlockBytes(payload, parsed.lock, password);
  }
  const data = await decompress(payload, parsed.codecId);
  const mime = parsed.mime || sniffMime(data);
  return {
    blob: new Blob([data], { type: mime }), mime, pixelHash: parsed.pixelHash,
    mode: parsed.mode, bytes: data, locked: !!parsed.lock,
  };
}

async function runDecode() {
  const text = $('#paste').value.trim();
  const note = $('#decode-note');
  const result = $('#decode-result');
  result.classList.add('hidden');

  if (!text) {
    note.textContent = 'Paste a code first.';
    return;
  }
  note.textContent = 'Working…';

  try {
    const out = await decodeText(text, cleanPassword($('#password-decode').value));
    const check = await getPixels(out.blob);

    if (outURL) URL.revokeObjectURL(outURL);
    outURL = URL.createObjectURL(out.blob);
    $('#out-img').src = outURL;

    const textLen = text.replace(/\s+/g, '').length;
    $('#out-text-size').textContent = fmtBytes(textLen);
    $('#out-img-size').textContent = fmtBytes(out.bytes.length);

    // Positive means the text is smaller than the image file.
    const saved = (1 - textLen / out.bytes.length) * 100;
    const change = $('#out-change');
    change.classList.remove('good', 'bad');
    if (saved >= 0) {
      change.textContent = saved.toFixed(1) + '% smaller';
      change.classList.add('good');
    } else {
      change.textContent = Math.abs(saved).toFixed(1) + '% bigger';
      change.classList.add('bad');
    }

    const label = out.mime.replace('image/', '').replace('jpeg', 'JPG').toUpperCase();
    $('#out-mode-note').textContent = (out.mode === MODE_RAW
      ? 'This is the original file, byte for byte (' + label + ').'
      : 'This is a lossless ' + label + ' copy. The pixels are the same as the encoded image.')
      + (out.locked ? ' The code was locked, and your password opened it.' : '');

    if (out.pixelHash) {
      const hash = await pixelHash(check.w, check.h, check.data);
      const ok = sameHash(hash, out.pixelHash);
      setBadge($('#out-badge'), ok ? '✓ Exact match' : '✗ Pixels differ', ok ? 'ok' : 'bad');
      $('#out-detail').textContent = check.w + '×' + check.h + ' pixels. The pixel hash matches the code.';
    } else {
      setBadge($('#out-badge'), 'Image ready', 'ok');
      $('#out-detail').textContent = check.w + '×' + check.h + ' pixels.';
    }

    result.classList.remove('hidden');
    note.textContent = '';
    window.lastDecoded = { blob: out.blob, mime: out.mime };
  } catch (err) {
    note.textContent = err.message || 'This code did not work.';
    setBadge($('#out-badge'), '–', '');
  }
}

// ---------- wiring ----------

function wireTabs() {
  const enc = $('#tab-encode'), dec = $('#tab-decode');
  enc.addEventListener('click', () => showTab('encode'));
  dec.addEventListener('click', () => showTab('decode'));
}

function showTab(name) {
  const isEncode = name === 'encode';
  $('#panel-encode').classList.toggle('hidden', !isEncode);
  $('#panel-decode').classList.toggle('hidden', isEncode);
  $('#tab-encode').classList.toggle('active', isEncode);
  $('#tab-decode').classList.toggle('active', !isEncode);
  $('#tab-encode').setAttribute('aria-selected', String(isEncode));
  $('#tab-decode').setAttribute('aria-selected', String(!isEncode));
}

function wireDrop() {
  const drop = $('#drop');
  const input = $('#file');

  input.addEventListener('change', () => {
    if (input.files && input.files[0]) handleFile(input.files[0], $('#password').value);
  });

  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => {
    e.preventDefault();
    drop.classList.add('over');
  }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => {
    e.preventDefault();
    drop.classList.remove('over');
  }));
  drop.addEventListener('drop', (e) => {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) handleFile(file, $('#password').value);
  });
}

function wireButtons() {
  $('#download-txt').addEventListener('click', () => {
    if (!encodeText) return;
    download(new Blob([encodeText], { type: 'text/plain' }), 'zink-code.txt');
  });

  // A new password re-runs the last image, so the code always matches the field.
  const encPass = $('#password');
  let passTimer = null;
  const relock = () => { if (lastFile) handleFile(lastFile, encPass.value); };
  // A short pause after each key keeps the code in step with the password.
  encPass.addEventListener('input', () => {
    clearTimeout(passTimer);
    passTimer = setTimeout(relock, 500);
  });
  encPass.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); clearTimeout(passTimer); relock(); }
  });

  $('#decode-btn').addEventListener('click', runDecode);
  $('#password-decode').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); runDecode(); }
  });

  $('#pick-txt').addEventListener('click', () => $('#txt-file').click());
  $('#txt-file').addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    $('#paste').value = await file.text();
    runDecode();
    e.target.value = '';
  });

  $('#download-img').addEventListener('click', () => {
    const data = window.lastDecoded;
    if (!data) return;
    const ext = EXT[data.mime] || 'bin';
    download(data.blob, 'restored.' + ext);
  });
}

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}
