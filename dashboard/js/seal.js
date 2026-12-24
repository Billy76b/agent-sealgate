import { s } from './dom.js';

/**
 * Draw an agent's seal from its seal hash, the way a banknote draws a rosette.
 * The same instruction files always give the same picture, and changing one
 * byte of them gives a different one, so a reseal can be seen at a glance.
 * It is a memory aid: the hash itself is what gets checked.
 */
export function sealMark(hash, { size = 72, broken = false, label } = {}) {
  const bytes = (/^[0-9a-f]{64}$/.test(hash) ? hash : '0'.repeat(64))
    .match(/../g)
    .map((b) => parseInt(b, 16));
  const at = (i) => bytes[i % 32] / 255;

  const ring = (radius, depth, lobes, phase) => {
    const steps = 180;
    let d = '';
    for (let i = 0; i <= steps; i++) {
      const a = (i / steps) * 2 * Math.PI;
      const r = radius + depth * Math.cos(lobes * a + phase);
      d += `${i ? 'L' : 'M'}${(50 + r * Math.cos(a)).toFixed(1)} ${(50 + r * Math.sin(a)).toFixed(1)}`;
    }
    return s('path', { d: `${d}Z` });
  };

  const rings = [ring(45, 1.6, 20 + (bytes[0] % 5) * 4, 0)];
  for (let k = 0; k < 3; k++) {
    const lobes = 3 + (bytes[1 + k * 4] % 9);
    const radius = 34 - k * 9 + at(2 + k * 4) * 4;
    const depth = 3 + at(3 + k * 4) * (6 - k);
    const phase = at(4 + k * 4) * 2 * Math.PI;
    rings.push(ring(radius, depth, lobes, phase), ring(radius, depth, lobes, phase + Math.PI));
  }
  const dots = [];
  for (let i = 0; i < 24; i++) {
    if (!((bytes[16 + (i >> 3)] >> (i % 8)) & 1)) continue;
    const a = (i / 24) * 2 * Math.PI;
    dots.push(
      s('circle', {
        cx: (50 + 40.5 * Math.cos(a)).toFixed(1),
        cy: (50 + 40.5 * Math.sin(a)).toFixed(1),
        r: 1.3,
      })
    );
  }
  return s(
    'svg',
    {
      class: `seal${broken ? ' seal-broken' : ''}`,
      viewBox: '0 0 100 100',
      width: size,
      height: size,
      ...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': 'true' }),
    },
    s('g', { class: 'seal-lines' }, rings),
    s('g', { class: 'seal-dots' }, dots),
    broken && s('path', { class: 'seal-crack', d: 'M61 -2L52 24L60 41L44 58L52 76L42 102' })
  );
}
