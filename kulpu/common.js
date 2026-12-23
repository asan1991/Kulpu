// Общее для окна блокировки и настроек: связь с background.js и Touch ID.
'use strict';
const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg)
  .catch(() => ({ ok: false, error: 'Расширение не ответило. Попробуйте ещё раз.' }));

const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

function explain(result) {
  if (result.error) return result.error;
  if (result.wait) return `Слишком много попыток. Повторите через ${Math.ceil(result.wait / 1000)} с.`;
  return 'Не подошло. Попробуйте ещё раз.';
}

const hasTouchId = () =>
  window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false) ?? false;

async function touchCreate() {
  const { challenge } = await send({ type: 'challenge' });
  const c = await navigator.credentials.create({ publicKey: {
    challenge: dec(challenge),
    rp: { name: 'Kulpu' }, // адрес не указываем: Chrome сам привяжет ключ к этому расширению
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'Kulpu', displayName: 'Kulpu' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
    timeout: 60000
  } });
  const r = c.response;
  return {
    id: c.id, alg: r.getPublicKeyAlgorithm(), key: enc(r.getPublicKey()),
    client: enc(r.clientDataJSON), data: enc(r.getAuthenticatorData())
  };
}

async function touchGet(id) {
  const { challenge } = await send({ type: 'challenge' });
  const c = await navigator.credentials.get({ publicKey: {
    challenge: dec(challenge),
    allowCredentials: [{ type: 'public-key', id: dec(id), transports: ['internal'] }],
    userVerification: 'required', timeout: 60000
  } });
  const r = c.response;
  return { id: c.id, client: enc(r.clientDataJSON), data: enc(r.authenticatorData), sig: enc(r.signature) };
}
