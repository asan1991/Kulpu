// Заставка нужна только под замком. Если она осталась от прошлого запуска, закрывается сама.
'use strict';
chrome.runtime.sendMessage({ type: 'state' }).then((s) => { if (!s.locked) window.close(); });
