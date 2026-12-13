(function () {
'use strict';
// رمزگذاری: استاندارد وب، بدون هیچ وابستگی. همین کد در مرورگر و در ابزار ساخت اجرا می‌شود، پس بسته‌ای که
// یک طرف می‌بندد طرف دیگر باز می‌کند. کلید از رمز عبور با پی‌بی‌کِی‌دی‌اف۲ و ششصد هزار دور مشتق می‌شود و
// بسته با ای‌ای‌اس جی‌سی‌ام مهر می‌شود؛ رمز غلط هرگز بسته را باز نمی‌کند.
// بسته = { v, kdf, iter, salt, iv, data } که salt و iv و data به شکل بیس‌شصت‌وچهارند.
const KDF_ITERATIONS = 600000;
const webcrypto = () => globalThis.crypto.subtle;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const toBase64 = (bytes) => {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
};
const fromBase64 = (text) => {
  let binary;
  try { binary = atob(String(text).replace(/\s+/g, '')); } catch { throw new Error('not-base64'); }
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
};
const utf8 = (bytes) => textDecoder.decode(bytes);
const utf8Bytes = (text) => textEncoder.encode(text);
const randomBytes = (size) => globalThis.crypto.getRandomValues(new Uint8Array(size));
// دو نوشتهٔ هم‌ارز از یک رمز، یک کلید می‌دهند
const normalizePassphrase = (passphrase) => String(passphrase).normalize('NFC');

// نمکِ شانزده‌بایتیِ تصادفی، به شکل بیس‌شصت‌وچهار؛ عمومی است و در هر بسته خودش می‌آید
const newSalt = () => toBase64(randomBytes(16));

// session = { key, salt }. کلید هرگز از حافظه بیرون کشیده نمی‌شود.
async function unlock(passphrase, salt) {
  const material = await webcrypto().importKey('raw', textEncoder.encode(normalizePassphrase(passphrase)), 'PBKDF2', false, ['deriveKey']);
  const key = await webcrypto().deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: fromBase64(salt), iterations: KDF_ITERATIONS },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  return { key, salt };
}

async function seal(session, text) {
  const iv = randomBytes(12);
  const sealed = await webcrypto().encrypt({ name: 'AES-GCM', iv }, session.key, textEncoder.encode(text));
  return { v: 1, kdf: 'PBKDF2-SHA-256', iter: KDF_ITERATIONS, salt: session.salt, iv: toBase64(iv), data: toBase64(new Uint8Array(sealed)) };
}

// با رمز غلط یا بستهٔ دست‌خورده خطای wrong-passphrase می‌دهد
async function open(session, envelope) {
  if (!envelope || typeof envelope !== 'object' || envelope.v !== 1 || typeof envelope.iv !== 'string' || typeof envelope.data !== 'string') {
    throw new Error('not-an-envelope');
  }
  try {
    const opened = await webcrypto().decrypt({ name: 'AES-GCM', iv: fromBase64(envelope.iv) }, session.key, fromBase64(envelope.data));
    return textDecoder.decode(opened);
  } catch {
    throw new Error('wrong-passphrase');
  }
}

// صفحهٔ قفل: رمز را می‌گیرد، بسته را باز می‌کند و دنیا را کامل نشان می‌دهد. پس از پانزده دقیقه پنهان‌ماندن
// یا سی دقیقه بی‌کاری دوباره قفل می‌شود.
// «به خاطر بسپار» کلیدِ بیرون‌کش‌نشدنی را در حافظهٔ همین مرورگر می‌گذارد، نه خودِ رمز را. دستگاهی که رمز را
// به خاطر نسپرده، در لحظهٔ قفل داده‌اش را از مرورگر پاک می‌کند؛ پیش از آن، دنیا تغییرهایش را به ابر می‌فرستد.
// زبانه‌ای که بسته شده ولی قفل نشده همان وعده را بعداً می‌گیرد: پرچمی می‌ماند و دنیا در نخستین اجرا تغییرهایش
// را می‌فرستد و پاک می‌شود. در دستگاهِ به‌خاطرسپرده پرچمی نیست؛ داده سر جایش می‌ماند.

const PACKAGE = 'private.enc';
const PENDING = 'world.lock.v1';
const LOCK_AFTER_HIDDEN_MS = 15 * 60 * 1000;
const LOCK_AFTER_IDLE_MS = 30 * 60 * 1000;
const IDLE_TICK_MS = 30000;
const BEFORE_LOCK_WAIT_MS = 12000;
const DB_NAME = 'world-lock';
const DB_STORE = 'keys';

const byId = (id) => document.getElementById(id);
let session = null; // کلیدِ باز؛ فقط در حافظه
let pack = null;    // بستهٔ رمزشده
let remembered = false;
let lastActive = Date.now();
let hiddenAt = 0;
let idleTick = 0;
let locking = false;

// ---- «به خاطر بسپار»: کلید در حافظهٔ این مرورگر، بیرون‌کش‌نشدنی ----
const openDb = () => new Promise((resolve, reject) => {
  const request = indexedDB.open(DB_NAME, 1);
  request.onupgradeneeded = () => request.result.createObjectStore(DB_STORE);
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error || new Error('no-indexeddb'));
});
const inStore = (mode, run) => openDb().then((db) => new Promise((resolve, reject) => {
  const tx = db.transaction(DB_STORE, mode);
  const request = run(tx.objectStore(DB_STORE));
  tx.oncomplete = () => { db.close(); resolve(request.result); };
  tx.onerror = () => { db.close(); reject(tx.error || new Error('no-indexeddb')); };
})).catch(() => null);
const loadKey = (salt) => inStore('readonly', (store) => store.get(salt)).then((key) => (key instanceof CryptoKey ? key : null));
const saveKey = (salt, key) => inStore('readwrite', (store) => store.put(key, salt));
const dropKey = (salt) => inStore('readwrite', (store) => store.delete(salt));

async function loadPack() {
  if (pack) return pack;
  const response = await fetch(PACKAGE, { cache: 'no-cache' });
  if (!response.ok) throw new Error('no-package');
  pack = await response.json();
  return pack;
}

const say = (message) => { byId('message').textContent = message; };
const busy = (on) => { byId('submit').disabled = on; };
const rememberedSalt = () => (pack && pack.salt) || '';

// passphrase = رمزِ تازه از کاربر؛ null یعنی با کلیدِ به‌خاطر‌سپرده‌شدهٔ این دستگاه
async function openWorld(passphrase) {
  const viaSaved = passphrase === null;
  busy(true);
  say('');
  try {
    const envelope = await loadPack();
    const saved = viaSaved ? await loadKey(envelope.salt) : null;
    if (viaSaved && !saved) return false;
    const opened = viaSaved ? { key: saved, salt: envelope.salt } : await unlock(passphrase, envelope.salt);
    const html = await open(opened, envelope);
    session = opened;
    // انتخابِ تازهٔ کاربر جای انتخابِ قبلی را می‌گیرد
    if (!viaSaved) {
      remembered = byId('remember').checked;
      if (remembered) await saveKey(envelope.salt, session.key);
      else await dropKey(envelope.salt);
    }
    byId('forget').hidden = !remembered;
    showWorld(html);
    return true;
  } catch (error) {
    session = null;
    if (viaSaved) {
      await dropKey(rememberedSalt());
      remembered = false;
      byId('forget').hidden = true;
      say('رمز عبور عوض شده است. رمز تازه را بنویس.');
    } else if (error.message === 'wrong-passphrase') say('رمز عبور درست نیست.');
    else say('بسته خوانده نشد. اینترنت را بررسی کن و صفحه را دوباره باز کن.');
    return false;
  } finally {
    busy(false);
  }
}

function showWorld(html) {
  // دنیای درون قاب برای همگام‌سازی از همین کلید استفاده می‌کند و فعالیتِ کاربر را همین‌جا خبر می‌دهد
  window.worldSession = session;
  const frame = byId('world');
  // تا سندِ تازه بار شود، کسی فکر نکند دنیا آماده است
  frame.dataset.ready = '0';
  frame.srcdoc = html;
  frame.hidden = false;
  byId('lock').hidden = true;
  lastActive = Date.now();
  clearInterval(idleTick);
  idleTick = setInterval(() => { if (Date.now() - lastActive >= LOCK_AFTER_IDLE_MS) lockNow(); }, IDLE_TICK_MS);
}

// دنیای درون قاب این را صدا می‌زند؛ رویدادهای ماوس و صفحه‌کلید درون قاب به این پنجره نمی‌رسند
function worldActivity() {
  lastActive = Date.now();
}
window.worldActivity = worldActivity;

// پرچمِ «دستگاهِ موقتِ بسته‌شده» یک بار به دنیا داده می‌شود و همان‌جا برداشته می‌شود
window.worldTakePending = () => {
  try {
    if (localStorage.getItem(PENDING) !== '1') return false;
    localStorage.removeItem(PENDING);
    return true;
  } catch { return false; }
};

async function lockNow() {
  if (locking) return;
  locking = true;
  clearInterval(idleTick);
  const frame = byId('world');
  const wasOpen = Boolean(session);
  let result = { left: 0, wiped: false };
  // پیش از رفتنِ کلید، دنیا تغییرهای همگام‌نشده‌اش را به ابر می‌فرستد و در دستگاهِ موقت داده را پاک می‌کند
  if (wasOpen && frame.contentWindow && typeof frame.contentWindow.worldBeforeLock === 'function') {
    const before = frame.contentWindow.worldBeforeLock({ wipe: !remembered });
    result = await Promise.race([before, new Promise((resolve) => setTimeout(() => resolve({ left: 0, wiped: false, pending: true }), BEFORE_LOCK_WAIT_MS))]);
  }
  session = null;
  window.worldSession = null;
  frame.dataset.ready = '0';
  frame.srcdoc = '';
  frame.hidden = true;
  byId('lock').hidden = false;
  byId('forget').hidden = !remembered;
  byId('remember').checked = remembered;
  byId('pass').value = '';
  say(result.left
    ? 'چند تغییر روی این مرورگر مانده چون به ابر نرسید. دفعهٔ بعد در «داده‌ها» همگام کن.'
    : result.pending ? 'قفل شد. اگر تغییری مانده باشد، دفعهٔ بعد در «داده‌ها» همگام کن.'
      : wasOpen && result.wiped ? 'قفل شد و دادهٔ این مرورگر پاک شد.' : '');
  byId('pass').placeholder = remembered ? 'این دستگاه رمز را به خاطر دارد؛ فقط «باز کردن» را بزن.' : 'رمز عبور';
  locking = false;
  byId('pass').focus();
}

// ---- رویدادها ----
byId('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const pass = byId('pass').value;
  if (pass) await openWorld(pass);
  else if (await loadKey(rememberedSalt() || ((await loadPack().catch(() => null)) || {}).salt)) await openWorld(null);
  else say('رمز عبور را بنویس.');
});

byId('forget').onclick = async () => {
  await loadPack().catch(() => null);
  await dropKey(rememberedSalt());
  remembered = false;
  byId('forget').hidden = true;
  byId('pass').placeholder = 'رمز عبور';
  say('این دستگاه رمز را فراموش کرد.');
};

for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']) addEventListener(type, worldActivity, { passive: true, capture: true });

document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  const away = hiddenAt ? Date.now() - hiddenAt : 0;
  hiddenAt = 0;
  if (session && away >= LOCK_AFTER_HIDDEN_MS) lockNow();
  else worldActivity();
});

// با بستنِ زبانه نمی‌شود منتظر ماند؛ درخواست برمی‌گردد و مرورگر آن را تا پایان می‌برد.
// اگر پاک‌کردن تمام نشده باشد، پرچم می‌ماند و دنیا در نخستین اجرا آن را تمام می‌کند.
addEventListener('pagehide', () => {
  const frame = byId('world');
  if (session && !remembered) {
    try { localStorage.setItem(PENDING, '1'); } catch { /* حافظه در دسترس نیست */ }
  }
  if (session && frame.contentWindow && typeof frame.contentWindow.worldBeforeLock === 'function') {
    frame.contentWindow.worldBeforeLock({ wipe: !remembered, keepalive: true });
  }
  session = null;
  window.worldSession = null;
});

// زبانه‌ای که از حافظهٔ مرورگر برگشته، کلیدش را از دست داده؛ بی‌درنگ قفل می‌شود
addEventListener('pageshow', (event) => {
  if (event.persisted) lockNow();
});

byId('world').addEventListener('load', () => { byId('world').dataset.ready = '1'; });

// ---- اجرا ----
(async () => {
  byId('pass').focus();
  try {
    const envelope = await loadPack();
    remembered = Boolean(await loadKey(envelope.salt));
    byId('forget').hidden = !remembered;
    if (remembered) {
      byId('pass').placeholder = 'این دستگاه رمز را به خاطر دارد؛ فقط «باز کردن» را بزن.';
      await openWorld(null);
    }
  } catch {
    say('بسته خوانده نشد. اینترنت را بررسی کن و صفحه را دوباره باز کن.');
  }
})();

})();