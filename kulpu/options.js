'use strict';
let state;

function show(id) {
  for (const s of ['setup', 'recovery', 'main']) $(s).hidden = s !== id;
}
function showCode(code) {
  $('code').textContent = code;
  show('recovery');
}

// ---------- Подтверждение личности ----------

function confirmIdentity() {
  const dialog = $('confirm');
  const message = dialog.querySelector('.message');
  message.textContent = '';
  $('confirmValue').value = '';
  $('confirmTouch').hidden = !state.methods.touch;
  dialog.showModal();
  $('confirmValue').focus();
  return new Promise((resolve) => {
    const attempt = async (method, value) => {
      const r = await send({ type: 'confirm', method, value });
      if (r.ok) return dialog.close('ok');
      $('confirmValue').value = '';
      message.textContent = explain(r);
    };
    $('confirmForm').onsubmit = (e) => {
      e.preventDefault();
      const value = $('confirmValue').value;
      if (value) attempt(/^\d+$/.test(value) && value.length === state.pinLength ? 'pin' : 'password', value);
    };
    $('confirmTouch').onclick = async () => {
      try { await attempt('touch', await touchGet(state.touchId)); } catch { message.textContent = 'Touch ID отменён.'; }
    };
    $('confirmCancel').onclick = () => dialog.close('');
    dialog.returnValue = '';
    dialog.onclose = () => resolve(dialog.returnValue === 'ok');
  });
}

// Отправляет запрос, а если нужно подтверждение, спрашивает его и повторяет.
async function secure(msg) {
  const r = await send(msg);
  if (!r.needAuth) return r;
  return await confirmIdentity() ? send(msg) : { ok: false, error: 'Отменено.' };
}

// Общая обработка форм: блокирует кнопку на время проверки и показывает ошибку.
function onSubmit(id, action) {
  const form = $(id);
  const message = form.querySelector('.message');
  const button = form.querySelector('button[type=submit]');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    message.textContent = '';
    button.disabled = true;
    const error = await action();
    button.disabled = false;
    if (error) message.textContent = error;
    else form.reset();
  });
}

onSubmit('setupForm', async () => {
  if ($('pin1').value !== $('pin2').value) return 'PIN-коды не совпадают.';
  if ($('new1').value !== $('new2').value) return 'Пароли не совпадают.';
  const r = await send({ type: 'setup', pin: $('pin1').value, password: $('new1').value });
  if (!r.ok) return explain(r);
  showCode(r.code);
});

onSubmit('pinForm', async () => {
  if ($('p1').value !== $('p2').value) return 'PIN-коды не совпадают.';
  const r = await secure({ type: 'setPin', pin: $('p1').value });
  if (!r.ok) return explain(r);
  $('pinBox').open = false;
  note('Новый PIN-код сохранён.');
  render();
});

onSubmit('passForm', async () => {
  if ($('ch1').value !== $('ch2').value) return 'Пароли не совпадают.';
  const r = await secure({ type: 'setPassword', password: $('ch1').value });
  if (!r.ok) return explain(r);
  showCode(r.code);
});

onSubmit('totpForm', async () => {
  const r = await secure({ type: 'addTotp', code: $('totpCode').value });
  if (!r.ok) return explain(r);
  $('totpForm').hidden = true;
  $('totpKey').textContent = '';
  render();
});

const note = (text) => { $('wayMessage').textContent = text; };

function drawQr(text) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const size = 5;
  const canvas = $('qr');
  canvas.width = canvas.height = (n + 8) * size;
  const g = canvas.getContext('2d');
  g.fillStyle = '#fff';
  g.fillRect(0, 0, canvas.width, canvas.height);
  g.fillStyle = '#000';
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    if (qr.isDark(y, x)) g.fillRect((x + 4) * size, (y + 4) * size, size, size);
  }
}

$('totpBtn').addEventListener('click', async () => {
  note('');
  if (state.methods.totp) {
    const r = await secure({ type: 'removeTotp' });
    if (!r.ok) note(explain(r));
    return render();
  }
  const r = await secure({ type: 'newTotp' });
  if (!r.ok) return note(explain(r));
  drawQr(`otpauth://totp/Kulpu:Chrome?secret=${r.secret}&issuer=Kulpu`);
  $('totpKey').textContent = r.secret.match(/.{4}/g).join(' ');
  $('totpForm').hidden = false;
  $('totpCode').focus();
});

$('touchBtn').addEventListener('click', async () => {
  note('');
  if (state.methods.touch) {
    const r = await secure({ type: 'removeTouch' });
    if (!r.ok) note(explain(r));
    return render();
  }
  const allowed = await secure({ type: 'authorize' });
  if (!allowed.ok) return note(explain(allowed));
  let value;
  try {
    value = await touchCreate();
  } catch {
    return note('Touch ID не подключён: запрос отменён или Chrome его не разрешил.');
  }
  const r = await send({ type: 'addTouch', value });
  if (!r.ok) note(explain(r));
  render();
});

$('disable').addEventListener('click', async () => {
  const r = await secure({ type: 'disable' });
  if (!r.ok) return note(explain(r));
  render();
});

$('codeSaved').addEventListener('click', () => {
  $('code').textContent = '';
  render();
});

$('lockNow').addEventListener('click', () => send({ type: 'lock' }));
$('editShortcut').addEventListener('click', () => chrome.tabs.create({ url: 'chrome://extensions/shortcuts' }));
$('openDetails').addEventListener('click', () =>
  chrome.tabs.create({ url: `chrome://extensions/?id=${chrome.runtime.id}` }));

// ---------- Обновление ----------

let update;
const versionNote = (text) => { $('updateNote').textContent = `Установлена версия ${chrome.runtime.getManifest().version}. ${text}`; };

// Блокирует кнопки на время работы и показывает понятную ошибку.
async function updating(action) {
  const buttons = [$('updateCheck'), $('updateInstall')];
  $('updateMessage').textContent = '';
  for (const b of buttons) b.disabled = true;
  try {
    await action();
  } catch (e) {
    $('updateMessage').textContent = e.friendly ? e.message : 'Не удалось обновить. Попробуйте ещё раз.';
  }
  for (const b of buttons) b.disabled = false;
}

$('updateCheck').addEventListener('click', () => updating(async () => {
  versionNote('Проверяю…');
  try {
    update = await updater.check();
  } catch (e) {
    versionNote('');
    throw e;
  }
  versionNote(update ? `Доступна ${update.version}, изменилось файлов: ${update.changed.length}.` : 'Это последняя версия.');
  $('updateInstall').hidden = $('updateHelp').hidden = !update;
  $('updateCheck').hidden = !!update;
}));

$('updateInstall').addEventListener('click', () => updating(async () => {
  const folder = await updater.chooseFolder();
  const allowed = await secure({ type: 'authorize' });
  if (!allowed.ok) throw Object.assign(new Error(explain(allowed)), { friendly: true });
  versionNote('Обновляю…');
  try {
    await updater.install(update, folder);
  } catch (e) {
    versionNote(`Доступна ${update.version}.`);
    throw e;
  }
  await secure({ type: 'restart' }); // страница закроется, Kulpu откроет её заново
}));

const CHECKS = ['lockOnStart', 'lockWithSystem', 'lockWhenAway'];
$('settings').addEventListener('change', async () => {
  const settings = { idleMinutes: Number($('idleMinutes').value) };
  for (const id of CHECKS) settings[id] = $(id).checked;
  const r = await send({ type: 'settings', settings });
  $('saved').textContent = r.ok ? 'Сохранено.' : explain(r);
});

async function render() {
  state = await send({ type: 'state' });
  if (!state.ready) return show('setup');
  for (const id of CHECKS) $(id).checked = state.settings[id];
  $('idleMinutes').value = String(state.settings.idleMinutes);
  const command = (await chrome.commands.getAll()).find((c) => c.name === 'lock-now');
  $('shortcut').textContent = command?.shortcut || 'сочетание клавиш (не задано)';
  $('incognito').hidden = await chrome.extension.isAllowedIncognitoAccess();

  const { touch, totp } = state.methods;
  const canTouch = await hasTouchId();
  $('touchBtn').textContent = touch ? 'Отключить' : 'Подключить';
  $('touchBtn').disabled = !touch && !canTouch;
  $('touchNote').textContent = touch ? 'Подключён' : canTouch ? 'Не подключён' : 'Недоступен на этом компьютере';
  $('totpBtn').textContent = totp ? 'Отключить' : 'Подключить';
  $('totpNote').textContent = totp ? 'Подключён' : 'Не подключён';
  if (location.hash === '#pin' || !state.hasPin || state.pinLength !== 4) $('pinBox').open = true;
  show('main');
}

versionNote(location.hash === '#updated' ? 'Обновление прошло успешно.' : '');
render().then(() => { if (location.hash === '#updated') $('update').scrollIntoView(); });
