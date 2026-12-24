import { h, s } from './dom.js';
import { fmt } from './format.js';

const STEP_HOURS = { '24h': 1, '7d': 6, '30d': 24 };

/** Group the server's hourly counts into columns on the reader's own clock. */
export function buckets(hours, range, from, now = new Date()) {
  const step = STEP_HOURS[range];
  const start = new Date(from);
  const cursor = new Date(start);
  cursor.setMinutes(0, 0, 0);
  cursor.setHours(step === 24 ? 0 : Math.floor(cursor.getHours() / step) * step);
  const out = [];
  while (cursor <= now) {
    const begin = new Date(Math.max(cursor, start));
    cursor.setHours(cursor.getHours() + step);
    out.push({ begin, end: new Date(cursor), passed: 0, refused: 0 });
  }
  for (const point of hours) {
    const t = new Date(point.hour);
    const b = out.find((x) => t >= x.begin && t < x.end);
    if (!b) continue;
    b.passed += point.passed;
    b.refused += point.refused;
  }
  return out;
}

const spanLabel = (b, range) => {
  if (range === '30d') {
    const partial = b.begin.getHours() !== 0;
    return partial ? `${fmt.shortDate(b.begin)}, from ${fmt.hour(b.begin)}` : fmt.shortDate(b.begin);
  }
  return `${fmt.shortDate(b.begin)}, ${fmt.hour(b.begin)} to ${fmt.hour(b.end)}`;
};

/** A round axis top at or above max, with 2 to 4 even steps. */
export function ticks(max) {
  if (max <= 4) return Array.from({ length: Math.max(1, max) + 1 }, (_, i) => i);
  const unit = 10 ** Math.floor(Math.log10(max));
  const step =
    [0.25, 0.5, 1, 2, 2.5, 5].map((m) => m * unit).find((x) => Number.isInteger(x) && max / x <= 4) ??
    unit * 5;
  const out = [];
  for (let v = 0; v < max + step; v += step) out.push(v);
  return out;
}

const HEIGHT = 200;
const PAD = { top: 10, right: 4, bottom: 26 };

/** Stacked columns: passed at the bottom, refused on top. */
export function gateChart(gate, range) {
  const data = buckets(gate.hours, range, gate.from);
  const axis = ticks(Math.max(...data.map((b) => b.passed + b.refused), 1));
  const top = axis.at(-1);
  const box = h('div', { class: 'chart-box' });
  const tip = h('div', { class: 'tip', hidden: true });
  let active = -1;

  const draw = (width) => {
    const left = 12 + 8 * Math.max(...axis.map((v) => fmt.number(v).length));
    const plotW = width - left - PAD.right;
    const plotH = HEIGHT - PAD.top - PAD.bottom;
    const slot = plotW / data.length;
    const bar = Math.max(2, Math.min(24, slot - 3));
    const y = (v) => PAD.top + plotH * (1 - v / top);
    const px = (v) => (plotH * v) / top;

    // A column with a rounded top; square where it meets the baseline or the gap
    const column = (x, yTop, height, rounded, cls) => {
      const r = rounded ? Math.min(4, bar / 2, height) : 0;
      return s('path', {
        class: cls,
        d: `M${x} ${yTop + height}V${yTop + r}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}V${yTop + height}Z`,
      });
    };

    // Label whole days on the 7-day view, so no date appears twice
    const labelled = data.flatMap((b, i) => (range !== '7d' || b.begin.getHours() === 0 ? [i] : []));
    const every = Math.ceil(labelled.length / Math.max(2, Math.floor(plotW / 76)));
    const labels = new Set(labelled.reverse().filter((_, n) => n % every === 0));
    const svg = s(
      'svg',
      {
        class: 'chart',
        width,
        height: HEIGHT,
        viewBox: `0 0 ${width} ${HEIGHT}`,
        role: 'group',
        tabindex: 0,
        'aria-label': `Gate decisions over time: ${fmt.number(gate.totals.passed)} passed, ${fmt.number(gate.totals.refused)} refused. Use the arrow keys to read each column.`,
        onkeydown: (e) => {
          const move = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
          if (!move) return;
          e.preventDefault();
          show(Math.min(data.length - 1, Math.max(0, active < 0 ? data.length - 1 : active + move)));
        },
        onblur: hide,
        onpointerleave: hide,
      },
      axis.map((v) => [
        s('line', { class: v ? 'grid' : 'base', x1: left, x2: width - PAD.right, y1: y(v), y2: y(v) }),
        s('text', { class: 'tick', x: left - 8, y: y(v) + 4, 'text-anchor': 'end' }, fmt.number(v)),
      ]),
      data.map((b, i) => {
        const x = left + i * slot + (slot - bar) / 2;
        const passed = px(b.passed);
        const refused = px(b.refused);
        const gap = b.passed && b.refused ? 2 : 0;
        return s(
          'g',
          { class: 'col', 'data-i': i },
          b.passed > 0 && column(x, y(b.passed), passed, !b.refused, 'passed'),
          b.refused > 0 && column(x, y(b.passed + b.refused), Math.max(1.5, refused - gap), true, 'refused'),
          labels.has(i) &&
            s(
              'text',
              {
                class: 'tick',
                y: HEIGHT - 6,
                x: x + bar / 2,
                'text-anchor': i === data.length - 1 ? 'end' : i === 0 ? 'start' : 'middle',
              },
              range === '24h' ? fmt.hour(b.begin) : fmt.shortDate(b.begin)
            ),
          s('rect', {
            class: 'hit',
            x: left + i * slot,
            y: PAD.top,
            width: slot,
            height: plotH,
            onpointerenter: () => show(i),
            onpointerdown: () => show(i),
          })
        );
      })
    );

    function show(i) {
      hide();
      active = i;
      const b = data[i];
      svg.querySelector(`[data-i="${i}"]`).classList.add('on');
      tip.replaceChildren(
        h('div', { class: 'tip-when' }, spanLabel(b, range)),
        h(
          'div',
          { class: 'tip-row' },
          h('i', { class: 'key passed' }),
          h('b', null, fmt.number(b.passed)),
          ' passed'
        ),
        h(
          'div',
          { class: 'tip-row' },
          h('i', { class: 'key refused' }),
          h('b', null, fmt.number(b.refused)),
          ' refused'
        )
      );
      tip.hidden = false;
      const mid = left + (i + 0.5) * slot;
      const half = tip.offsetWidth / 2;
      tip.style.setProperty('left', `${Math.min(width - half, Math.max(half, mid))}px`);
    }
    function hide() {
      svg.querySelector('.on')?.classList.remove('on');
      tip.hidden = true;
    }
    box.replaceChildren(svg, tip);
  };

  let drawn = 0;
  const fit = () => {
    const width = Math.floor(box.clientWidth);
    if (width > 0 && width !== drawn) draw((drawn = width));
  };
  if (typeof ResizeObserver === 'function') new ResizeObserver(fit).observe(box);
  queueMicrotask(fit);

  return h(
    'figure',
    { class: 'gate-chart' },
    h(
      'figcaption',
      { class: 'legend' },
      h('span', null, h('i', { class: 'swatch passed' }), 'Passed'),
      h('span', null, h('i', { class: 'swatch refused' }), 'Refused')
    ),
    box,
    h(
      'details',
      null,
      h('summary', null, 'Show as a table'),
      h(
        'div',
        { class: 'scroll' },
        h(
          'table',
          null,
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              h('th', null, 'Time'),
              h('th', { class: 'num' }, 'Passed'),
              h('th', { class: 'num' }, 'Refused')
            )
          ),
          h(
            'tbody',
            null,
            [...data]
              .reverse()
              .filter((b) => b.passed || b.refused)
              .map((b) =>
                h(
                  'tr',
                  null,
                  h('td', null, spanLabel(b, range)),
                  h('td', { class: 'num' }, fmt.number(b.passed)),
                  h('td', { class: 'num' }, fmt.number(b.refused))
                )
              )
          )
        )
      )
    )
  );
}
