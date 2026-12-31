/**
 * Build elements without ever parsing HTML. Names, user agents and paths come
 * from strangers, so every string becomes a text node or an attribute value,
 * never markup. The page's Trusted Types policy enforces the same rule.
 */
const SVG = 'http://www.w3.org/2000/svg';

function make(el, props, children) {
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key === 'style')
      for (const [k, v] of Object.entries(value)) el.style.setProperty(k, v);
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  el.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false));
  return el;
}

export const h = (tag, props, ...children) => make(document.createElement(tag), props, children);
export const s = (tag, props, ...children) =>
  make(document.createElementNS(SVG, tag), props, children);

const ICONS = {
  good: 'M4 10.5l4 4 8-9',
  refused: 'M5 5l10 10M15 5L5 15',
  soon: 'M10 4v7M10 15.2v.1',
  overview: 'M3 17V9l7-6 7 6v8h-5v-5H8v5z',
  sites: 'M10 17a7 7 0 100-14 7 7 0 000 14zM3 10h14M10 3c2.5 2 2.5 12 0 14M10 3c-2.5 2-2.5 12 0 14',
  agents: 'M10 9.5a3.2 3.2 0 100-6.4 3.2 3.2 0 000 6.4zM3.8 17c.5-3.2 3-5 6.2-5s5.7 1.800 6.200 5',
  gate: 'M3 17V6M17 17V6M3 8h14M3 13h14M7 8v5M13 8v5',
  activity: 'M10 5.500V10l3 2M17 10a7 7 0 11-14 0 7 7 0 0114 0z',
  account: 'M3 6h14v9H3zM3 9h14M6 12.500h3',
};

/** A decorative icon; put words beside it. */
export const icon = (name) =>
  s(
    'svg',
    { class: `icon icon-${name}`, viewBox: '0 0 20 20', 'aria-hidden': 'true' },
    s('path', { d: ICONS[name] })
  );
