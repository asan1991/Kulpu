// Обновление из GitHub. Сеть используется только здесь и только после нажатия кнопки.
// Скачиваются лишь изменившиеся файлы, каждый сверяется с контрольной суммой из репозитория.
'use strict';
const updater = (() => {
  const REPO = 'asan1991/Kulpu';
  const FOLDER = 'kulpu/';
  const PROBE = 'update-check.txt';
  const fail = (text) => { throw Object.assign(new Error(text), { friendly: true }); };

  async function load(url) {
    const r = await fetch(url, { cache: 'no-store', credentials: 'omit' })
      .catch(() => fail('Нет связи с GitHub. Проверьте интернет и попробуйте ещё раз.'));
    if (r.status === 403 || r.status === 429) fail('GitHub просит подождать. Попробуйте через час.');
    if (!r.ok) fail(`GitHub ответил ошибкой ${r.status}. Попробуйте позже.`);
    return r;
  }
  const api = async (path) => (await load(`https://api.github.com/repos/${REPO}/${path}`)).json();

  // Так Git считает сумму файла, поэтому её можно сравнить с той, что хранит GitHub.
  async function gitSum(bytes) {
    const head = new TextEncoder().encode(`blob ${bytes.length}\0`);
    const all = new Uint8Array(head.length + bytes.length);
    all.set(head);
    all.set(bytes, head.length);
    return [...new Uint8Array(await crypto.subtle.digest('SHA-1', all))].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  const installed = (path) => fetch(chrome.runtime.getURL(path), { cache: 'no-store' })
    .then(async (r) => (r.ok ? new Uint8Array(await r.arrayBuffer()) : null)).catch(() => null);

  async function download(commit, file) {
    const r = await load(`https://raw.githubusercontent.com/${REPO}/${commit}/${FOLDER}${file.path}`);
    const bytes = new Uint8Array(await r.arrayBuffer());
    if (await gitSum(bytes) !== file.sha) fail('Файл с GitHub скачался с ошибкой. Ничего не изменено, попробуйте ещё раз.');
    return bytes;
  }

  function newer(a, b) {
    const [x, y] = [a, b].map((v) => v.split('.').map(Number));
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
      if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
    }
    return false;
  }

  // Возвращает null, если стоит последняя версия, иначе номер версии и список изменившихся файлов.
  async function check() {
    const { sha: commit, commit: { tree } } = await api('commits/main');
    const list = await api(`git/trees/${tree.sha}?recursive=1`);
    const files = list.tree.filter((f) => f.type === 'blob' && f.path.startsWith(FOLDER))
      .map((f) => ({ path: f.path.slice(FOLDER.length), sha: f.sha }));
    const main = files.find((f) => f.path === 'manifest.json');
    if (list.truncated || !main || files.some((f) => !/^\w[\w.-]*(\/\w[\w.-]*)*$/.test(f.path))) {
      fail('Не удалось прочитать список файлов на GitHub.');
    }
    const current = chrome.runtime.getManifest();
    const next = JSON.parse(new TextDecoder().decode(await download(commit, main)));
    if (next.key !== current.key) fail('На GitHub лежит другое расширение. Обновление отменено.');
    if (!newer(next.version, current.version)) return null;
    const changed = [];
    for (const f of files) {
      const mine = await installed(f.path);
      if (!mine || await gitSum(mine) !== f.sha) changed.push(f);
    }
    return { version: next.version, commit, changed };
  }

  // ---------- Папка расширения ----------

  // Chrome позволяет запомнить выбранную папку только в IndexedDB.
  function store(mode, action) {
    return new Promise((resolve, reject) => {
      const open = indexedDB.open('kulpu', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('folder');
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        try {
          const request = action(open.result.transaction('folder', mode).objectStore('folder'));
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        } catch (e) {
          reject(e);
        }
        open.result.close(); // закроется сама, когда запрос завершится
      };
    });
  }

  async function open(folder, path, create) {
    const parts = path.split('/');
    const name = parts.pop();
    for (const p of parts) folder = await folder.getDirectoryHandle(p, { create });
    return folder.getFileHandle(name, { create });
  }
  async function write(folder, path, bytes) {
    const out = await (await open(folder, path, true)).createWritable();
    await out.write(bytes);
    await out.close();
  }

  // Проверяет, что это папка, из которой Chrome запустил расширение: записанный файл должен быть виден изнутри.
  async function isOurs(folder) {
    const mark = crypto.randomUUID();
    await write(folder, PROBE, new TextEncoder().encode(mark));
    const seen = await installed(PROBE);
    await folder.removeEntry(PROBE).catch(() => {});
    return !!seen && new TextDecoder().decode(seen) === mark;
  }

  // Вызывать сразу после нажатия кнопки, иначе Chrome не покажет выбор папки.
  async function chooseFolder() {
    const saved = await store('readonly', (s) => s.get('handle')).catch(() => null);
    if (saved && await saved.requestPermission({ mode: 'readwrite' }).catch(() => '') === 'granted'
      && await isOurs(saved).catch(() => false)) return saved;
    let folder;
    try {
      folder = await showDirectoryPicker({ id: 'kulpu', mode: 'readwrite' });
    } catch (e) {
      fail(e.name === 'AbortError' ? 'Папка не выбрана, обновление отменено.' : 'Нажмите «Обновить» ещё раз и выберите папку.');
    }
    // Если выбрали распакованный архив целиком, берём папку kulpu внутри него.
    if (!await folder.getFileHandle('manifest.json').catch(() => null)) {
      folder = await folder.getDirectoryHandle('kulpu').catch(() => fail('В этой папке нет расширения Kulpu.'));
    }
    const ours = await isOurs(folder).catch(() => fail('В эту папку нельзя записать. Если она защищена, обновите её скриптом.'));
    if (!ours) fail('Это не та папка: Chrome запускает Kulpu из другой. Её путь виден на карточке Kulpu в chrome://extensions.');
    await store('readwrite', (s) => s.put(folder, 'handle')).catch(() => {});
    return folder;
  }

  // Сначала скачивает и проверяет всё, потом пишет. При сбое записи возвращает прежние файлы.
  async function install(update, folder) {
    const files = [];
    for (const f of update.changed) files.push({ ...f, bytes: await download(update.commit, f), old: await installed(f.path) });
    files.sort((a, b) => (a.path === 'manifest.json') - (b.path === 'manifest.json'));
    const done = [];
    try {
      for (const f of files) {
        done.push(f);
        await write(folder, f.path, f.bytes);
        const now = await installed(f.path);
        if (!now || await gitSum(now) !== f.sha) throw new Error(f.path);
      }
    } catch {
      let restored = true;
      for (const f of done) if (f.old) await write(folder, f.path, f.old).catch(() => { restored = false; });
      fail(restored ? 'Не удалось записать файлы. Прежняя версия возвращена.'
        : 'Не удалось записать файлы. Скачайте архив с GitHub и замените папку kulpu вручную.');
    }
  }

  return { check, chooseFolder, install };
})();
