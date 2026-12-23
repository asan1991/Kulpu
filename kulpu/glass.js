// Жидкое стекло: края элементов с data-lens преломляют фон, как линза.
// Карта смещения считается один раз для каждого размера, постоянной анимации нет.
'use strict';
const lensIds = new Map();

function lensFilter(w, h, r, edge) {
  const name = [w, h, r, edge].join('-');
  if (lensIds.has(name)) return lensIds.get(name);
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const g = canvas.getContext('2d');
  const image = g.createImageData(w, h);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const px = x + .5 - w / 2;
    const py = y + .5 - h / 2;
    const qx = Math.abs(px) - (w / 2 - r);
    const qy = Math.abs(py) - (h / 2 - r);
    let nx = 0, ny = 0, dist; // направление к краю и расстояние до него
    if (qx > 0 && qy > 0) {
      const l = Math.hypot(qx, qy);
      dist = l - r;
      nx = qx / l;
      ny = qy / l;
    } else if (qx > qy) { dist = qx - r; nx = 1; } else { dist = qy - r; ny = 1; }
    const t = Math.min(1, Math.max(0, 1 + dist / edge));
    const bend = (1 - Math.sqrt(1 - t * t * .98)) * 127;
    image.data.set([128 - Math.sign(px) * nx * bend, 128 - Math.sign(py) * ny * bend, 128, 255], (y * w + x) * 4);
  }
  g.putImageData(image, 0, 0);
  const id = 'lens' + lensIds.size;
  document.body.insertAdjacentHTML('beforeend', `<svg class="defs" width="0" height="0" aria-hidden="true">
    <filter id="${id}" x="0" y="0" width="100%" height="100%" color-interpolation-filters="sRGB">
      <feImage href="${canvas.toDataURL()}" x="0" y="0" width="${w}" height="${h}" result="map" preserveAspectRatio="none"/>
      <feDisplacementMap in="SourceGraphic" in2="map" scale="${Math.round(edge * 1.6)}" xChannelSelector="R" yChannelSelector="G"/>
      <feGaussianBlur stdDeviation="0.7"/>
    </filter></svg>`);
  lensIds.set(name, id);
  return id;
}

function applyGlass() {
  for (const el of document.querySelectorAll('[data-lens]')) {
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    if (!w || !h) continue; // скрыт: посчитаем, когда покажут
    const r = Math.min(parseFloat(getComputedStyle(el).borderTopLeftRadius) || 0, w / 2, h / 2);
    const id = lensFilter(w, h, r, Math.min(Number(el.dataset.lens), h / 2));
    el.style.backdropFilter = `blur(${el.dataset.blur || 2}px) url(#${id}) saturate(1.35)`;
  }
}
