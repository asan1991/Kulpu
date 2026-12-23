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

// Размытый фон рисуется один раз маленькой картинкой, а растягивает её видеокарта: процессор не занят.
async function drawBackdrop() {
  const scene = document.querySelector('.scene').cloneNode(true);
  scene.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  scene.setAttribute('width', 320);
  scene.setAttribute('height', 200);
  const image = new Image();
  image.src = 'data:image/svg+xml,' + encodeURIComponent(new XMLSerializer().serializeToString(scene));
  await image.decode();
  const g = $('backdrop').getContext('2d');
  g.filter = 'blur(12px) brightness(.8)';
  g.drawImage(image, -30, -30, 380, 260); // с запасом, чтобы края не светлели
}
drawBackdrop().catch(() => {}); // без картинки останется ровный тёмный фон

// Карточку можно двигать мышью внутри окна, фон при этом стоит на месте.
const card = $('card');
let shift = { x: 0, y: 0 };
let grab;

function moveCard(x, y) {
  const maxX = Math.max(0, (innerWidth - card.offsetWidth) / 2);
  const maxY = Math.max(0, (innerHeight - card.offsetHeight) / 2);
  shift = { x: Math.max(-maxX, Math.min(maxX, x)), y: Math.max(-maxY, Math.min(maxY, y)) };
  card.style.translate = `${shift.x}px ${shift.y}px`;
}

card.addEventListener('pointerdown', (e) => {
  if (e.button || e.target.closest('button, input')) return;
  e.preventDefault(); // поле PIN-кода не должно терять фокус
  card.setPointerCapture(e.pointerId);
  grab = { x: e.clientX - shift.x, y: e.clientY - shift.y };
});
card.addEventListener('pointermove', (e) => { if (grab) moveCard(e.clientX - grab.x, e.clientY - grab.y); });
card.addEventListener('lostpointercapture', () => { grab = null; });
addEventListener('resize', () => moveCard(shift.x, shift.y));

// Само окно тоже можно потащить за заголовок. Chrome сообщает об этом, только когда его отпустили,
// поэтому страница сама держит спрятанные окна под серединой замка. Запас по бокам большой, хватает 10 проверок в секунду.
let lastX = screenX;
setInterval(async () => {
  if (screenX === lastX) return;
  lastX = screenX;
  const { stash = {} } = await chrome.storage.session.get('stash');
  for (const [id, { now }] of Object.entries(stash)) {
    if (!now) continue;
    const left = Math.round(screenX + (outerWidth - now.width) / 2);
    const right = screen.availLeft + screen.availWidth - now.width;
    chrome.windows.update(Number(id), { left: Math.max(screen.availLeft, Math.min(right, left)) }).catch(() => {});
  }
}, 100);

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
