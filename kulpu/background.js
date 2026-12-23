// Kulpu: вся логика блокировки. Сетевых запросов здесь нет: на GitHub ходит только updater.js по кнопке в настройках.
'use strict';

const LOCK_URL = chrome.runtime.getURL('lock.html');
const COVER_URL = chrome.runtime.getURL('cover.html');
const ORIGIN = chrome.runtime.getURL('');
const PAGE_ORIGIN = ORIGIN.slice(0, -1);
const WINDOW_TYPES = ['normal', 'popup', 'devtools'];
// Под окном блокировки лежит шторка: окошко с картинкой и без вкладок. Спрятанные окна стоят под ней,
// поэтому при перетаскивании замка видна только шторка. Уже 500 точек Chrome обычное окно не сделает.
const STASH_SIZE = { width: 500, height: 120 };
const SHADE_SIZE = { width: 540, height: 160 };
const LOCK_SIZE = { width: 560, height: 456 };
const EDGE = 10;
// Столько поправок подряд, потом окна не трогаем, пока не пройдёт пауза: рывки хуже неточности.
const MAX_FIXES = 8;
const FIX_PAUSE = 3000;
const ITERATIONS = 600000;
const MIN_PASSWORD = 8;
const PIN_LENGTH = 4;
const PIN_ATTEMPTS = 10; // после стольких ошибок подряд PIN не принимается, нужен другой способ
const AUTH_MS = 5 * 60000; // сколько действует подтверждение личности в настройках
const DEFAULTS = { lockOnStart: true, lockWithSystem: true, lockWhenAway: true, idleMinutes: 10 };

const local = chrome.storage.local;
const session = chrome.storage.session;

// Все операции идут строго по очереди, чтобы события окон не мешали друг другу
// и чтобы нельзя было подбирать код параллельными запросами.
let queue = Promise.resolve();
function serial(fn) {
  const run = queue.then(() => fn());
  queue = run.catch((e) => console.warn('Kulpu:', e));
  return run;
}

async function getSettings() {
  const { settings } = await local.get('settings');
  return { ...DEFAULTS, ...settings };
}

// ---------- Хеши ----------

const toB64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const toB64url = (bytes) => toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));

function same(a, b) {
  let diff = a.length ^ b.length;
  for (let i = 0; i < b.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function derive(secret, salt, iterations) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
}

async function makeRecord(secret) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { salt: toB64(salt), hash: toB64(await derive(secret, salt, ITERATIONS)), iterations: ITERATIONS };
}

const matches = async (secret, record) =>
  !!record && same(await derive(secret, fromB64(record.salt), record.iterations), fromB64(record.hash));

// Код восстановления: 24 символа из 32 возможных, то есть 120 случайных бит.
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const cleanCode = (s) => s.toUpperCase().replace(/[\s-]/g, '');
function makeCode() {
  const chars = [...crypto.getRandomValues(new Uint8Array(24))].map((b) => CODE_ALPHABET[b % 32]).join('');
  return chars.match(/.{4}/g).join('-');
}

// ---------- Google Authenticator (TOTP, RFC 6238) ----------

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function toB32(bytes) {
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  return bits.match(/.{5}/g).map((x) => B32[parseInt(x, 2)]).join('');
}
function fromB32(s) {
  const bits = [...s].map((c) => B32.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Uint8Array.from(bits.match(/.{8}/g), (x) => parseInt(x, 2));
}

async function totp(secret, step) {
  const key = await crypto.subtle.importKey('raw', fromB32(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new DataView(new ArrayBuffer(8));
  msg.setUint32(0, Math.floor(step / 2 ** 32));
  msg.setUint32(4, step >>> 0);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const at = mac[19] & 15;
  const n = ((mac[at] & 127) << 24 | mac[at + 1] << 16 | mac[at + 2] << 8 | mac[at + 3]) % 1e6;
  return String(n).padStart(6, '0');
}

// Возвращает номер 30-секундного шага, которому подходит код, или 0. Соседние шаги прощают неточные часы.
async function totpStep(secret, code) {
  const now = Math.floor(Date.now() / 30000);
  for (const step of [now, now - 1, now + 1]) if (await totp(secret, step) === code) return step;
  return 0;
}

// ---------- Touch ID (WebAuthn) ----------

async function newChallenge() {
  const challenge = toB64url(crypto.getRandomValues(new Uint8Array(32)));
  await session.set({ challenge: { value: challenge, until: Date.now() + 120000 } });
  return challenge;
}

async function takeChallenge() {
  const { challenge } = await session.get('challenge');
  await session.remove('challenge'); // каждый запрос годится один раз
  return challenge && Date.now() < challenge.until ? challenge.value : null;
}

// Подпись приходит в формате DER, а WebCrypto ждёт два числа по 32 байта.
function derToRaw(der) {
  const out = new Uint8Array(64);
  let at = 2;
  for (const end of [32, 64]) {
    const len = der[at + 1];
    const num = der.slice(at + 2, at + 2 + len);
    const trimmed = num.length > 32 ? num.slice(num.length - 32) : num;
    out.set(trimmed, end - trimmed.length);
    at += 2 + len;
  }
  return out;
}

function clientDataOk(json, type, challenge) {
  const data = JSON.parse(new TextDecoder().decode(json));
  return !!challenge && data.type === type && data.challenge === challenge && data.origin === PAGE_ORIGIN;
}

async function authDataOk(data) {
  const rpOk = same(data.slice(0, 32), await sha256(new TextEncoder().encode(PAGE_ORIGIN)));
  return rpOk && (data[32] & 5) === 5; // человек присутствовал и подтвердил личность
}

async function checkTouch(touch, a) {
  const challenge = await takeChallenge();
  if (!touch || !a || a.id !== touch.id) return false;
  const [client, data, sig] = [a.client, a.data, a.sig].map(fromB64);
  if (!clientDataOk(client, 'webauthn.get', challenge) || !await authDataOk(data)) return false;
  const es = touch.alg === -7;
  const key = await crypto.subtle.importKey('spki', fromB64(touch.key),
    es ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const signed = new Uint8Array([...data, ...await sha256(client)]);
  return crypto.subtle.verify(es ? { name: 'ECDSA', hash: 'SHA-256' } : 'RSASSA-PKCS1-v1_5', key, es ? derToRaw(sig) : sig, signed);
}

// ---------- Проверка личности ----------

const delayFor = (n) => (n < 5 ? 0 : Math.min(30 * 2 ** (n - 5), 900) * 1000);

async function waitLeft() {
  const { fails } = await local.get('fails');
  if (!fails) return 0;
  // Ограничение сверху нужно на случай, если системные часы перевели назад.
  return Math.min(Math.max(0, fails.until - Date.now()), delayFor(fails.n));
}

async function verify({ method, value }) {
  const { auth, fails } = await local.get(['auth', 'fails']);
  if (!auth) return { ok: false };

  // Отпечаток проверяет сама macOS, подбирать здесь нечего, поэтому паузы на него не действуют.
  if (method === 'touch') {
    const ok = await checkTouch(auth.touch, value).catch(() => false);
    if (ok) await local.remove('fails');
    return ok ? { ok } : { ok, error: 'Отпечаток не подтверждён.' };
  }

  const wait = await waitLeft();
  if (wait) return { ok: false, wait };
  if (typeof value !== 'string' || !value || value.length > 1024) return { ok: false };
  const n = (fails?.n || 0) + 1;
  if (method === 'pin' && n > PIN_ATTEMPTS) {
    return { ok: false, error: 'PIN-код отключён после 10 ошибок. Войдите другим способом.' };
  }
  // Попытка записывается до проверки: прервать процесс и сбросить счётчик не выйдет.
  await local.set({ fails: { n, until: Date.now() + delayFor(n) } });

  let ok = false;
  let error;
  if (method === 'pin') ok = await matches(value, auth.pin);
  else if (method === 'password') ok = await matches(value, auth.password);
  else if (method === 'code') ok = await matches(cleanCode(value), auth.recovery);
  else if (method === 'totp' && auth.totp) {
    const step = await totpStep(auth.totp.secret, value.replace(/\s/g, ''));
    if (step && step <= auth.totp.last) error = 'Этот код уже использован. Дождитесь следующего.';
    else if (step) {
      ok = true;
      auth.totp.last = step;
      await local.set({ auth });
    }
  }
  if (ok) {
    await local.remove('fails');
    return { ok };
  }
  return { ok, error, wait: delayFor(n) };
}

const makePin = async (pin) => ({ ...await makeRecord(pin), length: pin.length });

const grant = () => session.set({ authUntil: Date.now() + AUTH_MS });
async function granted() {
  const { authUntil = 0 } = await session.get('authUntil');
  return Date.now() < authUntil;
}

function pinError(pin) {
  if (typeof pin !== 'string' || !/^\d+$/.test(pin) || pin.length !== PIN_LENGTH) return `PIN-код: ровно ${PIN_LENGTH} цифры.`;
  const steps = new Set([...pin].slice(1).map((d, i) => d - pin[i]));
  if (steps.size === 1 && [0, 1, -1].includes([...steps][0])) return 'Слишком простой PIN-код.';
}
function passwordError(p) {
  if (typeof p !== 'string' || p.length < MIN_PASSWORD || p.length > 1024) {
    return `Пароль должен быть не короче ${MIN_PASSWORD} символов.`;
  }
}

async function patchAuth(patch) {
  const { auth } = await local.get('auth');
  await local.set({ auth: { ...auth, ...patch } });
}

async function savePassword(password, more = {}) {
  const code = makeCode();
  await patchAuth({ ...more, password: await makeRecord(password), recovery: await makeRecord(cleanCode(code)) });
  return { ok: true, code };
}

// ---------- Блокировка ----------

async function lock(focus = true) {
  const { auth, locked } = await local.get(['auth', 'locked']);
  if (!auth) {
    if (focus) await chrome.runtime.openOptionsPage();
    return;
  }
  await chrome.alarms.clearAll();
  if (!locked) {
    const focused = (await chrome.windows.getAll({ windowTypes: ['normal', 'popup'] })).find((w) => w.focused);
    await session.remove('authUntil');
    await session.set({ stash: {}, lastFocused: focused?.id ?? null });
    fixes = 0;
    await local.set({ locked: true });
  }
  await enforce(focus);
}

// Окна не сворачиваются и не закрываются: Kulpu открывает в каждом заставку, уменьшает его
// и ставит под шторку, а поверх шторки кладёт окно блокировки. Страницы при этом живы, загрузки идут, в Док ничего не улетает.

const coverTab = (win) => win.tabs?.find((t) => (t.url || t.pendingUrl) === COVER_URL);
const near = (a, b) => ['left', 'top', 'width', 'height'].every((k) => Math.abs(a[k] - b[k]) <= 2);
const boundsOf = ({ left, top, width, height }) => ({ left, top, width, height });
const place = (area, { width, height }) => ({
  left: Math.round(area.left + (area.width - width) / 2),
  top: Math.round(area.top + (area.height - height) / 2),
  width, height
});

// Помещает прямоугольник на экран целиком: лишнее обрезает, остальное сдвигает.
const fit = (b, area) => {
  const width = Math.min(b.width, area.width);
  const height = Math.min(b.height, area.height);
  return {
    left: Math.max(area.left, Math.min(b.left, area.left + area.width - width)),
    top: Math.max(area.top, Math.min(b.top, area.top + area.height - height)),
    width, height
  };
};
const inside = (a, b) => a.left >= b.left - 2 && a.top >= b.top - 2
  && a.left + a.width <= b.left + b.width + 2 && a.top + a.height <= b.top + b.height + 2;
// Размер, который закрывает все перечисленные окна с запасом по краям.
const cover = (min, list) => ({
  width: Math.max(min.width, ...list.map((b) => b.width + EDGE * 2)),
  height: Math.max(min.height, ...list.map((b) => b.height + EDGE * 2))
});

// Рабочая область экрана, на котором находится окно.
async function screenOf(win) {
  const screens = await chrome.system.display.getInfo();
  const x = win ? win.left + win.width / 2 : NaN;
  const y = win ? win.top + win.height / 2 : NaN;
  return (screens.find(({ bounds: b }) => x >= b.left && x < b.left + b.width && y >= b.top && y < b.top + b.height)
    || screens.find((s) => s.isPrimary) || screens[0]).workArea;
}

// Важно только, чтобы окно было закрыто шторкой. Точное место не проверяем: macOS может его слегка поправить.
const isStashed = (win, saved, shade) => !!saved?.now && win.state === 'normal' && inside(win, shade)
  && (saved.noCover || !!coverTab(win)?.active);

async function stashWindow(win, area, shade, stash) {
  const ready = coverTab(win);
  // Заставка в ещё не спрятанном окне осталась от перезапуска под замком: прежний размер неизвестен, берём удобный.
  const bounds = ready ? place(area, { width: Math.round(area.width * .85), height: Math.round(area.height * .9) }) : boundsOf(win);
  const tab = win.tabs?.find((t) => t.active && t !== ready) ?? win.tabs?.find((t) => t !== ready);
  const saved = stash[win.id] ??= { state: win.state, bounds, tab: tab?.id };
  // Запись делаем до изменений, чтобы окно можно было вернуть на место при любом сбое.
  await session.set({ stash });
  if (ready) {
    if (!ready.active) await chrome.tabs.update(ready.id, { active: true }).catch(() => {});
  } else if (!saved.noCover) {
    const ok = win.type === 'normal' && !win.incognito
      && await chrome.tabs.create({ windowId: win.id, url: COVER_URL, active: true }).catch(() => null);
    if (!ok) saved.noCover = true; // в инкогнито и во всплывающих окнах заставку не открыть
  }
  if (win.state !== 'normal') await chrome.windows.update(win.id, { state: 'normal' }).catch(() => {});
  await chrome.windows.update(win.id, place(shade, STASH_SIZE)).catch(() => {});
  let now = await chrome.windows.get(win.id).catch(() => null);
  if (now && !inside(now, shade)) {
    // Окно с закреплёнными вкладками бывает шире, тогда ставим его по настоящему размеру.
    await chrome.windows.update(win.id, place(shade, now)).catch(() => {});
    now = await chrome.windows.get(win.id).catch(() => null);
  }
  if (now) saved.now = boundsOf(now);
}

async function restoreWindow(id, saved, focused) {
  const win = await chrome.windows.get(id, { populate: true }).catch(() => null);
  if (!win) return;
  if (saved.tab) await chrome.tabs.update(saved.tab, { active: true }).catch(() => {});
  const extra = coverTab(win);
  if (extra) await chrome.tabs.remove(extra.id).catch(() => {});
  await chrome.windows.update(id, saved.bounds).catch(() => {});
  const state = saved.state === 'locked-fullscreen' ? 'fullscreen' : saved.state;
  if (state !== 'normal') await chrome.windows.update(id, { state }).catch(() => {});
  if (focused) await chrome.windows.update(id, { focused: true }).catch(() => {});
}

let fixes = 0;
let fixedAt = 0;

// Приводит окна в нужный вид: сверху окно блокировки, под ним шторка, под ней остальные.
async function enforce(focus = false, attempt = 0) {
  const { locked } = await local.get('locked');
  if (!locked) return;

  const { lockWindow, shadeWindow, shadeSize = SHADE_SIZE, raised, stash = {} } =
    await session.get(['lockWindow', 'shadeWindow', 'shadeSize', 'raised', 'stash']);
  let windows = await chrome.windows.getAll({ populate: true, windowTypes: WINDOW_TYPES });
  // Замок и шторка, оставшиеся от прошлого запуска Chrome, не нужны.
  const stale = windows.filter((w) => w.type === 'popup' && ![lockWindow, shadeWindow].includes(w.id)
    && [LOCK_URL, COVER_URL].includes(w.tabs?.[0]?.url));
  windows = windows.filter((w) => !stale.includes(w));
  let lockWin = windows.find((w) => w.id === lockWindow);
  let shadeWin = windows.find((w) => w.id === shadeWindow);
  const others = windows.filter((w) => w !== lockWin && w !== shadeWin);
  if (!lockWin && !others.length && !stale.length) return; // браузер закрывают, мешать не нужно

  const intruder = others.some((w) => w.focused) || !!shadeWin?.focused;
  const active = focus || windows.some((w) => w.focused);
  if (['minimized', 'fullscreen'].includes(lockWin?.state)) {
    lockWin = await chrome.windows.update(lockWin.id, { state: 'normal' }).catch(() => lockWin);
  }

  // Замок можно поставить куда угодно. Когда его отпустили, шторка и окна переезжают под него.
  const area = await screenOf(lockWin || others.find((w) => w.focused) || others[0]);
  const settled = shadeWin?.state === 'normal' && lockWin && inside(shadeWin, lockWin);
  const target = settled ? boundsOf(shadeWin) : fit(place(lockWin || area, shadeSize), area);
  // Свёрнутые самим человеком окна остаются в Доке.
  const loose = others.filter((w) => w.state !== 'minimized' && !isStashed(w, stash[w.id], target));
  const moveShade = !settled && !(shadeWin?.state === 'normal' && near(shadeWin, target));

  // Если система раз за разом ставит окна по-своему, перестаём спорить, иначе они будут дёргаться.
  if (Date.now() - fixedAt > FIX_PAUSE) fixes = 0;
  const allowed = fixes < MAX_FIXES;
  if (allowed && (loose.length || moveShade || intruder)) {
    fixes++;
    fixedAt = Date.now();
  }

  // Сначала уходят окна, потом шторка: на старом месте их до конца закрывает она, на новом уже замок.
  if (allowed) await Promise.all(loose.map((w) => stashWindow(w, area, target, stash)));
  const hidden = others.filter((w) => w.state !== 'minimized').map((w) => stash[w.id]?.now).filter(Boolean);
  const size = cover(target, hidden);
  const grown = size.width > target.width || size.height > target.height;
  const shade = grown ? fit(place(target, size), area) : target;
  await session.set({ stash, shadeSize: size });
  if (!shadeWin) {
    shadeWin = await chrome.windows.create({ url: COVER_URL, type: 'popup', ...shade, focused: active });
    await session.set({ shadeWindow: shadeWin.id });
  } else if (allowed && (moveShade || grown)) {
    if (shadeWin.state !== 'normal') await chrome.windows.update(shadeWin.id, { state: 'normal' }).catch(() => {});
    await chrome.windows.update(shadeWin.id, shade).catch(() => {});
  }

  const lockSize = cover(LOCK_SIZE, [shade]);
  let created = false;
  if (!lockWin) {
    lockWin = await chrome.windows.create({ url: LOCK_URL, type: 'popup', ...fit(place(shade, lockSize), area), focused: active });
    await session.set({ lockWindow: lockWin.id });
    created = true;
  } else if (allowed && grown && !inside(shade, lockWin)) {
    await chrome.windows.update(lockWin.id, fit(place(lockWin, lockSize), area)).catch(() => {});
  }

  // Порядок окон меняет только фокус. Пока человек в другой программе, его не трогаем и наводим порядок позже.
  if (active && !created && (focus || !raised || (allowed && (intruder || loose.length)))) {
    await chrome.windows.update(shadeWin.id, { focused: true }).catch(() => {});
    await chrome.windows.update(lockWin.id, { focused: true }).catch(() => {});
  }
  await session.set({ raised: active });
  for (const w of stale) await chrome.windows.remove(w.id).catch(() => {});

  // Выход из полноэкранного режима занимает время, поэтому результат перепроверяется.
  if (allowed && loose.length && attempt < 6) {
    setTimeout(() => serial(() => enforce(false, attempt + 1)), 400);
  }
}

async function unlock() {
  const { stash = {}, lastFocused, lockWindow, shadeWindow } =
    await session.get(['stash', 'lastFocused', 'lockWindow', 'shadeWindow']);
  await local.set({ locked: false });

  // Первым открываем окно, с которым человек работал, и сразу убираем замок. Остальные следом.
  const ids = Object.keys(stash).map(Number).sort((a, b) => (b === lastFocused) - (a === lastFocused));
  const windows = await chrome.windows.getAll({ windowTypes: ['normal'] });
  const first = ids.find((id) => windows.some((w) => w.id === id)) ?? ids[0];
  if (first != null) await restoreWindow(first, stash[first], true);
  else if (!windows.length) await chrome.windows.create({});
  for (const id of [lockWindow, shadeWindow]) if (id != null) await chrome.windows.remove(id).catch(() => {});
  await Promise.all(ids.filter((id) => id !== first).map((id) => restoreWindow(id, stash[id])));
  if (first != null && ids.length > 1) await chrome.windows.update(first, { focused: true }).catch(() => {});

  await session.remove(['stash', 'lastFocused', 'lockWindow', 'shadeWindow', 'shadeSize', 'raised']);
  const pages = await chrome.runtime.getContexts({ contextTypes: ['TAB'], documentUrls: [LOCK_URL, COVER_URL] });
  for (const p of pages) await chrome.tabs.remove(p.tabId).catch(() => {});
}

// ---------- Автоблокировка ----------

// Видео узнаём по звуку в открытой вкладке: доступ к содержимому сайтов для этого не нужен.
// Тихое место в фильме не считается концом, пока не прошла минута.
async function videoPlaying() {
  const windows = await chrome.windows.getAll({ populate: true, windowTypes: ['normal', 'popup'] });
  const open = windows.filter((w) => w.state !== 'minimized').flatMap((w) => w.tabs.filter((t) => t.active));
  const { quiet } = await session.get('quiet');
  return open.some((t) => t.audible || (t.id === quiet?.tab && Date.now() - quiet.at < 60000));
}

const chromeFocused = async () =>
  (await chrome.windows.getAll({ windowTypes: WINDOW_TYPES })).some((w) => w.focused);

async function autoLock(reason) {
  const { auth, locked } = await local.get(['auth', 'locked']);
  if (!auth || locked) return;
  if (await videoPlaying()) {
    // Пока идёт видео, раз в минуту смотрим, не закончилось ли оно.
    await chrome.alarms.create('video-' + reason, { delayInMinutes: 1 });
    return;
  }
  await lock(reason === 'idle');
}

async function onAlarm(name) {
  const s = await getSettings();
  if (!s.idleMinutes) return;
  if (name === 'away' || name === 'video-away') {
    if (s.lockWhenAway && !await chromeFocused()) await autoLock('away');
  } else if (name === 'video-idle') {
    // Человек вернулся к компьютеру: отсчёт начнётся заново сам.
    if (await chrome.idle.queryState(60) !== 'active') await autoLock('idle');
  }
}

async function watchAway(id) {
  await chrome.alarms.clear('away');
  await chrome.alarms.clear('video-away');
  if (id !== chrome.windows.WINDOW_ID_NONE) return;
  const { auth, locked } = await local.get(['auth', 'locked']);
  const s = await getSettings();
  if (auth && !locked && s.lockWhenAway && s.idleMinutes) {
    await chrome.alarms.create('away', { delayInMinutes: s.idleMinutes });
  }
}

async function applyIdle() {
  const { idleMinutes } = await getSettings();
  chrome.idle.setDetectionInterval(Math.max(1, idleMinutes || 1) * 60);
}

// ---------- Запуск и события ----------

// Память сессии пуста после запуска браузера и после включения расширения.
serial(async () => {
  await applyIdle();
  const { alive } = await session.get('alive');
  if (alive) return;
  await session.set({ alive: true });
  const { auth, locked, updatedAt } = await local.get(['auth', 'locked', 'updatedAt']);
  await local.remove('updatedAt');
  // Обновление только что подтвердил сам человек, второй раз код не спрашиваем.
  if (!locked && Date.now() - updatedAt < 15000) return void await chrome.tabs.create({ url: ORIGIN + 'options.html#updated' });
  if (auth && (locked || (await getSettings()).lockOnStart)) {
    await local.set({ locked: true });
    await enforce(true);
  }
});

chrome.runtime.onStartup.addListener(() => {}); // будит расширение при старте браузера

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'lock', title: 'Заблокировать Chrome', contexts: ['page'] });
  });
  if (reason === 'install') return chrome.runtime.openOptionsPage();
  const { auth } = await local.get('auth');
  if (auth?.pin && !auth.pin.length) chrome.tabs.create({ url: ORIGIN + 'options.html#pin' });
});

chrome.action.onClicked.addListener(() => serial(() => lock()));
chrome.contextMenus.onClicked.addListener(() => serial(() => lock()));
chrome.commands.onCommand.addListener((c) => { if (c === 'lock-now') serial(() => lock()); });
chrome.alarms.onAlarm.addListener((a) => serial(() => onAlarm(a.name)));

chrome.idle.onStateChanged.addListener((state) => serial(async () => {
  const s = await getSettings();
  if (state === 'locked' && s.lockWithSystem) {
    if ((await local.get('auth')).auth) await lock();
  } else if (state !== 'active' && s.idleMinutes) await autoLock('idle');
}));

chrome.windows.onCreated.addListener(() => serial(() => { fixes = 0; return enforce(); }), { windowTypes: WINDOW_TYPES });

chrome.windows.onFocusChanged.addListener((id) => serial(async () => {
  await watchAway(id);
  if (id !== chrome.windows.WINDOW_ID_NONE) await enforce();
}), { windowTypes: WINDOW_TYPES });

chrome.windows.onRemoved.addListener((id) => serial(async () => {
  const windows = await chrome.windows.getAll({ windowTypes: WINDOW_TYPES });
  if (windows.length) return enforce(id === (await session.get('lockWindow')).lockWindow);
  // На Mac браузер живёт и без окон: следующее открытое окно тоже спросит код.
  const { auth } = await local.get('auth');
  if (auth && (await getSettings()).lockOnStart) await local.set({ locked: true });
}), { windowTypes: WINDOW_TYPES });

// Переключили вкладку или сдвинули окно под замком: прячем снова.
// Чужая вкладка прячется всегда, на неё ограничение поправок не действует.
chrome.tabs.onActivated.addListener(() => serial(() => { fixes = 0; return enforce(); }));
let settle;
chrome.windows.onBoundsChanged.addListener(() => {
  clearTimeout(settle);
  settle = setTimeout(() => serial(() => enforce()), 120);
});

// Если в окне блокировки открыли другую страницу, возвращаем его на место.
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.audible === false && tab.active) session.set({ quiet: { tab: tabId, at: Date.now() } });
  if (info.status !== 'complete' || tab.url === LOCK_URL) return;
  serial(async () => {
    const { locked } = await local.get('locked');
    const { lockWindow } = await session.get('lockWindow');
    if (locked && tab.windowId === lockWindow) await chrome.tabs.update(tabId, { url: LOCK_URL });
  });
});

// ---------- Запросы от страниц расширения ----------

const WHEN_LOCKED = ['state', 'challenge', 'unlock', 'lock'];
const NEED_AUTH = ['authorize', 'setPin', 'setPassword', 'addTouch', 'removeTouch', 'newTotp', 'addTotp', 'removeTotp', 'disable', 'restart'];

const handlers = {
  async state() {
    const { auth, locked, fails } = await local.get(['auth', 'locked', 'fails']);
    return {
      ready: !!auth, locked: !!locked, settings: await getSettings(), wait: await waitLeft(),
      methods: { pin: !!auth?.pin && !(fails?.n >= PIN_ATTEMPTS), password: !!auth?.password, touch: !!auth?.touch, totp: !!auth?.totp },
      hasPin: !!auth?.pin, pinLength: auth?.pin ? auth.pin.length ?? 6 : PIN_LENGTH, // у PIN из версии 2.0 было 6 цифр
      touchId: auth?.touch?.id
    };
  },

  challenge: async () => ({ ok: true, challenge: await newChallenge() }),

  async unlock(msg) {
    const { locked } = await local.get('locked');
    if (!locked) return { ok: false };
    const result = await verify(msg);
    if (!result.ok) return result;
    const forgot = !['pin', 'touch'].includes(msg.method);
    if (forgot) await grant();
    await unlock();
    // Вошли запасным способом: сразу предлагаем задать новый PIN-код.
    if (forgot) await chrome.tabs.create({ url: ORIGIN + 'options.html#pin' });
    return result;
  },

  async confirm(msg) {
    const result = await verify(msg);
    if (result.ok) await grant();
    return result;
  },

  async setup({ pin, password }) {
    const { auth } = await local.get('auth');
    const error = auth ? 'Защита уже настроена.' : pinError(pin) || passwordError(password);
    if (error) return { ok: false, error };
    const result = await savePassword(password, { pin: await makePin(pin) });
    await grant();
    return result;
  },

  authorize: async () => ({ ok: true }),

  async setPin({ pin }) {
    const error = pinError(pin);
    if (error) return { ok: false, error };
    await patchAuth({ pin: await makePin(pin) });
    await local.remove('fails');
    return { ok: true };
  },

  async setPassword({ password }) {
    const error = passwordError(password);
    return error ? { ok: false, error } : savePassword(password);
  },

  async addTouch({ value }) {
    const ok = clientDataOk(fromB64(value.client), 'webauthn.create', await takeChallenge())
      && await authDataOk(fromB64(value.data)) && [-7, -257].includes(value.alg);
    if (!ok) return { ok: false, error: 'Не удалось подключить Touch ID.' };
    await patchAuth({ touch: { id: value.id, key: value.key, alg: value.alg } });
    return { ok: true };
  },
  async removeTouch() { await patchAuth({ touch: undefined }); return { ok: true }; },

  async newTotp() {
    const secret = toB32(crypto.getRandomValues(new Uint8Array(20)));
    await session.set({ newTotp: secret });
    return { ok: true, secret };
  },
  async addTotp({ code }) {
    const { newTotp } = await session.get('newTotp');
    const last = newTotp && await totpStep(newTotp, String(code).replace(/\s/g, ''));
    if (!last) return { ok: false, error: 'Код не подошёл. Проверьте время на телефоне и попробуйте следующий.' };
    await patchAuth({ totp: { secret: newTotp, last } });
    await session.remove('newTotp');
    return { ok: true };
  },
  async removeTotp() { await patchAuth({ totp: undefined }); return { ok: true }; },

  async disable() { await local.remove(['auth', 'locked', 'fails']); return { ok: true }; },

  // Файлы уже обновлены, осталось перезапустить расширение.
  async restart() {
    await local.set({ updatedAt: Date.now() });
    setTimeout(() => chrome.runtime.reload(), 100);
    return { ok: true };
  },

  async settings({ settings }) {
    await local.set({
      settings: {
        lockOnStart: !!settings.lockOnStart,
        lockWithSystem: !!settings.lockWithSystem,
        lockWhenAway: !!settings.lockWhenAway,
        idleMinutes: Math.min(240, Math.max(0, Math.floor(Number(settings.idleMinutes) || 0)))
      }
    });
    await applyIdle();
    return { ok: true };
  },

  async lock() { await lock(); return { ok: true }; }
};

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(ORIGIN)) return;
  if (!msg || !Object.hasOwn(handlers, msg.type)) return;
  serial(async () => {
    const { locked } = await local.get('locked');
    // Пока браузер заблокирован, настройки менять нельзя.
    if (locked && !WHEN_LOCKED.includes(msg.type)) return { ok: false, error: 'Сначала разблокируйте Chrome.' };
    if (NEED_AUTH.includes(msg.type) && !await granted()) return { ok: false, needAuth: true };
    return handlers[msg.type](msg);
  }).then(reply, () => reply({ ok: false, error: 'Внутренняя ошибка. Попробуйте ещё раз.' }));
  return true;
});
