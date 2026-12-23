'use strict';
const message = $('message');
const LABELS = { password: 'Пароль', totp: 'Код из Google Authenticator', code: 'Код восстановления' };
let state;
let method;
let timer;

function show(id) {
  for (const s of ['main', 'more', 'one']) $(s).hidden = s !== id;
  message.textContent = '';
  document.body.classList.toggle('sub', id !== 'main');
  applyGlass();
  if (id === 'main') $('pin').focus();
}

function setBusy(busy) {
  for (const id of ['pin', 'value', 'oneSubmit']) $(id).disabled = busy;
  document.body.classList.toggle('busy', busy);
}

function countdown(ms) {
  clearInterval(timer);
  const end = Date.now() + ms;
  setBusy(true);
  const tick = () => {
    const left = Math.ceil((end - Date.now()) / 1000);
    if (left > 0) {
      message.textContent = `Слишком много попыток. Повторите через ${left} с.`;
      return;
    }
    clearInterval(timer);
    message.textContent = '';
    setBusy(false);
  };
  tick();
  timer = setInterval(tick, 500);
}

function drawDots() {
  document.querySelectorAll('.dots i').forEach((dot, i) => dot.classList.toggle('on', i < $('pin').value.length));
}

function wrong(input) {
  input.value = '';
  drawDots();
  const field = input.closest('.field');
  field.classList.remove('wrong');
  void field.offsetWidth; // перезапускает анимацию
  field.classList.add('wrong');
}

async function tryUnlock(how, value, input) {
  setBusy(true);
  message.textContent = '';
  const result = await send({ type: 'unlock', method: how, value });
  if (result.ok) return; // окно закроет background.js
  if (input) wrong(input);
  if (result.wait) return countdown(result.wait);
  setBusy(false);
  message.textContent = explain(result);
  input?.focus();
}

$('pin').addEventListener('input', () => {
  $('pin').value = $('pin').value.replace(/\D/g, '');
  drawDots();
  if ($('pin').value.length === state.pinLength) tryUnlock('pin', $('pin').value, $('pin'));
});
$('pinForm').addEventListener('submit', (e) => e.preventDefault());

let asking = false;
let mayAsk = true; // запрашивать отпечаток без нажатия: один раз на каждое появление окна

async function askTouch() {
  if (asking || !state?.methods.touch) return;
  asking = true;
  mayAsk = false;
  message.textContent = '';
  try {
    const value = await touchGet(state.touchId);
    await tryUnlock('touch', value);
  } catch {
    message.textContent = 'Введите PIN-код или нажмите на отпечаток.';
  }
  // Системное окошко Touch ID само забирает и возвращает фокус, это не считается уходом.
  setTimeout(() => { asking = false; }, 500);
}

function autoTouch() {
  if (mayAsk && document.hasFocus() && !$('main').hidden) askTouch();
}

$('touch').addEventListener('click', askTouch);
addEventListener('focus', autoTouch);
addEventListener('blur', () => { if (!asking) mayAsk = true; });

$('oneForm').addEventListener('submit', (e) => {
  e.preventDefault();
  if ($('value').value) tryUnlock(method, $('value').value, $('value'));
});

for (const b of document.querySelectorAll('[data-method]')) {
  b.addEventListener('click', () => {
    method = b.dataset.method;
    show('one');
    $('oneLabel').textContent = LABELS[method];
    $('value').type = method === 'password' ? 'password' : 'text';
    $('value').value = '';
    $('value').focus();
  });
}
$('forgot').addEventListener('click', () => show('more'));
$('other').addEventListener('click', () => show('more'));
$('back').addEventListener('click', () => show('main'));

// Chrome сообщает расширению о сдвиге окна, только когда его отпустили. Поэтому страница сама следит,
// где она на экране, и ведёт спрятанные окна за собой, иначе при перетаскивании их было бы видно.
let stash = {};
chrome.storage.session.get('stash').then((s) => { stash = s.stash ?? {}; });
chrome.storage.session.onChanged.addListener((c) => { if (c.stash) stash = c.stash.newValue ?? {}; });

const place = () => [screenX, screenY, outerWidth, outerHeight].join();
let last = place();
let movedAt = 0;
let moving = false;

async function moveHidden() {
  if (moving) return; // следующий кадр возьмёт уже новое место
  moving = true;
  const at = last;
  await Promise.all(Object.entries(stash).map(([id, { now }]) => now && chrome.windows.update(Number(id), {
    left: Math.round(screenX + (outerWidth - now.width) / 2),
    top: Math.round(screenY + (outerHeight - now.height) / 2)
  }).catch(() => {})));
  moving = false;
  if (at !== last) moveHidden();
}

// В покое хватает 20 сравнений в секунду, во время движения проверяем каждый кадр.
function follow() {
  const at = place();
  if (at !== last) {
    last = at;
    movedAt = performance.now();
    moveHidden();
  }
  if (performance.now() - movedAt < 500) requestAnimationFrame(follow);
  else setTimeout(follow, 50);
}
follow();

// Перетащенная ссылка открылась бы прямо в этом окне, поэтому перетаскивание отключено.
for (const type of ['dragover', 'drop', 'contextmenu']) {
  addEventListener(type, (e) => e.preventDefault());
}

send({ type: 'state' }).then((s) => {
  if (!s.locked) return window.close();
  state = s;
  $('pin').maxLength = s.pinLength;
  document.querySelector('.dots').append(...Array.from({ length: s.pinLength }, () => document.createElement('i')));
  const { touch, pin } = s.methods;
  $('touch').hidden = !touch;
  $('plain').hidden = touch;
  $('title').textContent = touch ? 'Приложите палец к Touch ID' : 'Введите PIN-код';
  $('hint').textContent = touch && pin ? 'или введите PIN-код' : '';
  $('pinForm').hidden = !s.methods.pin;
  document.querySelector('[data-method=totp]').hidden = !s.methods.totp;
  show(s.methods.pin || s.methods.touch ? 'main' : 'more');
  if (s.wait) countdown(s.wait);
  autoTouch();
});
