/**
 * The dashboard's pages, run in jsdom with a stand-in for the API.
 * Most of it feeds the pages hostile names, paths and user agents.
 */
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readdirSync, readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';

const lib = createRequire(import.meta.url)('../../packages/agent-sealgate-verify/agent.js');
const JS = new URL('../../dashboard/js/', import.meta.url);

const EVIL = '<img src=x onerror="globalThis.hacked=1"><script>globalThis.hacked=1</script>';
const ID = `agt_${'a1'.repeat(12)}`;
const HOUR = 3_600_000;
const iso = (offset = 0) => new Date(Date.now() + offset).toISOString();
const tick = (ms = 5) => new Promise((r) => setTimeout(r, ms));

const agent = (over = {}) => ({
  id: ID,
  name: 'deploy-bot',
  owner: 'Acme Ops',
  publicKey: 'AA',
  keyid: 'k'.repeat(43),
  sealHash: 'ab'.repeat(32),
  status: 'ACTIVE',
  revokedAt: null,
  revokedReason: null,
  createdAt: iso(-90 * HOUR),
  health: 'good',
  issues: [],
  lastPassedAt: iso(-HOUR),
  lastRefusedAt: null,
  sealedFiles: [
    {
      artifactId: 'f1',
      contentHash: 'cd'.repeat(32),
      valid: true,
      type: 'SKILL',
      platform: 'CLAUDE_CODE',
      sealedAt: iso(),
      expiresAt: iso(999 * HOUR),
    },
  ],
  keys: [
    {
      keyid: 'k'.repeat(43),
      publicKey: 'AA',
      status: 'current',
      createdAt: iso(),
      retiresAt: null,
      revokedAt: null,
    },
    {
      keyid: 'o'.repeat(43),
      publicKey: 'BB',
      status: 'retiring',
      createdAt: iso(-50 * HOUR),
      retiresAt: iso(5 * HOUR),
      revokedAt: null,
    },
  ],
  ...over,
});
const gate = (over = {}) => ({
  scope: 'server',
  mode: 'strict',
  keptDays: 30,
  from: iso(-7 * 24 * HOUR),
  totals: { passed: 5, refused: 7 },
  // The current hour, so it is in the chart's last column whatever time the test runs
  hours: [{ hour: iso(), passed: 5, refused: 7 }],
  reasons: [
    { passed: false, reason: 'unverified', count: 7 },
    { passed: true, reason: 'agent-signature', count: 5 },
  ],
  entries: [
    {
      id: 'e1',
      source: 'GATE',
      outcome: 'REFUSED',
      reason: 'unverified',
      detail: 'No proof',
      agentId: null,
      agentName: null,
      bot: null,
      method: 'GET',
      path: '/x',
      ipAddress: '203.0.113.9',
      userAgent: 'curl',
      count: 7,
      lastAt: iso(-HOUR),
    },
  ],
  more: false,
  server: { replayStore: 'redis' },
  ...over,
});
const activity = (over = {}) => ({
  entries: [
    {
      id: 'l1',
      action: 'USER_LOGIN',
      status: 'SUCCESS',
      severity: 'INFO',
      resource: 'user',
      resourceId: 'u',
      ipAddress: '203.0.113.9',
      userAgent: 'x',
      at: iso(-HOUR),
      agentName: null,
    },
  ],
  more: false,
  ...over,
});
const account = {
  user: { id: 'cuid123', email: 'a@b.co', apiKeyPrefix: 'sg_12345678', createdAt: iso() },
  operator: true,
  expiresAt: iso(9 * HOUR),
};

let dom, calls, startDashboard, chart, headline;
const $ = (sel) => dom.window.document.querySelector(sel);
const $$ = (sel) => [...dom.window.document.querySelectorAll(sel)];
const button = (text) => $$('button').find((b) => b.textContent === text);
const text = () => $('#app').textContent;

function fakeApi(over = {}) {
  const base = {
    session: async () => account,
    signIn: async () => account,
    signOut: async () => null,
    signOutEverywhere: async () => null,
    agents: async () => [agent()],
    gate: async () => gate(),
    activity: async () => activity(),
    sites: async () => ({ sites: [], visits: [] }),
    addSite: async () => ({ id: 's1', name: 'Shop', key: 'sgsite_secret' }),
    removeSite: async () => null,
    revokeAgent: async () => ({}),
    rotateAgentKey: async () => ({}),
    revokeAgentKey: async () => ({}),
    replaceApiKey: async () => ({ apiKey: 'sg_new_secret', apiKeyPrefix: 'sg_new_secr' }),
    ...over,
  };
  return Object.fromEntries(
    Object.entries(base).map(([k, f]) => [
      k,
      async (...a) => {
        calls.push([k, ...a]);
        return f(...a);
      },
    ])
  );
}
const fail =
  (status, message = 'no') =>
  async () => {
    throw Object.assign(new Error(message), { status });
  };

async function open(hash = '', over = {}) {
  dom.window.location.hash = hash;
  await tick();
  await startDashboard({ root: $('#app'), api: fakeApi(over) });
  await tick();
}
const submit = async () => {
  $('dialog form').dispatchEvent(
    new dom.window.Event('submit', { cancelable: true, bubbles: true })
  );
  await tick(60);
};

before(async () => {
  dom = new JSDOM('<!doctype html><div id="app"></div>', {
    url: 'http://localhost/dashboard/',
    pretendToBeVisual: true,
  });
  const { window } = dom;
  // jsdom has no modal dialogs or layout
  window.HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '');
  };
  window.HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open');
    this.dispatchEvent(new window.Event('close'));
  };
  Object.defineProperty(window.HTMLElement.prototype, 'clientWidth', { get: () => 640 });
  window.scrollTo = () => {};
  for (const k of ['document', 'location', 'Event']) globalThis[k] = window[k];
  globalThis.addEventListener = window.addEventListener.bind(window);
  globalThis.scrollTo = window.scrollTo;
  ({ startDashboard } = await import(new URL('app.js', JS)));
  chart = await import(new URL('chart.js', JS));
  ({ headline } = await import(new URL('views.js', JS)));
});
beforeEach(() => {
  calls = [];
  $('#app').replaceChildren();
  $$('dialog').forEach((d) => d.remove());
  delete globalThis.hacked;
});
after(() => dom.window.close());

test('no page code can parse text as HTML or keep secrets in the browser', () => {
  for (const file of readdirSync(JS)) {
    const code = readFileSync(new URL(file, JS), 'utf8');
    assert.doesNotMatch(
      code,
      /innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|srcdoc|\beval\(|new Function/,
      file
    );
    assert.doesNotMatch(code, /localStorage|sessionStorage|document\.cookie|indexedDB/, file);
  }
});

test('hostile text stays text on every page', async () => {
  const evil = {
    agents: async () => [
      agent({
        name: EVIL,
        owner: EVIL,
        health: 'refused',
        issues: [{ level: 'refused', message: EVIL }],
        sealHash: EVIL,
        revokedReason: EVIL,
        sealedFiles: [
          {
            artifactId: EVIL,
            contentHash: EVIL,
            valid: true,
            type: EVIL,
            platform: EVIL,
            sealedAt: iso(),
            expiresAt: iso(),
          },
        ],
      }),
    ],
    gate: async () =>
      gate({
        mode: EVIL,
        reasons: [{ passed: false, reason: EVIL, count: 1 }],
        entries: [
          {
            ...gate().entries[0],
            path: EVIL,
            userAgent: EVIL,
            detail: EVIL,
            bot: EVIL,
            agentName: EVIL,
            agentId: EVIL,
            ipAddress: EVIL,
            method: EVIL,
          },
        ],
      }),
    activity: async () =>
      activity({
        entries: [
          {
            ...activity().entries[0],
            action: EVIL,
            userAgent: EVIL,
            resource: 'agent',
            resourceId: EVIL,
            agentName: EVIL,
          },
        ],
      }),
    session: async () => ({ ...account, user: { id: EVIL, email: EVIL, apiKeyPrefix: EVIL } }),
  };
  for (const hash of [
    'overview',
    'agents',
    `agent-${ID.slice(4)}`,
    'gate',
    'activity',
    'account',
  ]) {
    await open(hash, evil);
    assert.equal($$('img, script').length, 0, `${hash} made an element from text`);
    assert.ok(text().includes('<img src=x'), `${hash} should show the text as written`);
    assert.equal(globalThis.hacked, undefined);
  }
});

test('signs in, says when it fails, and never keeps the password', async () => {
  let ok = false;
  await open('', {
    session: fail(401),
    signIn: async () => {
      if (!ok) throw Object.assign(new Error('Invalid credentials'), { status: 401 });
      return account;
    },
  });
  assert.equal($('form').method, 'post');
  const go = async () => {
    $('form').dispatchEvent(new dom.window.Event('submit', { cancelable: true }));
    await tick();
  };
  $('[name=email]').value = 'a@b.co';
  $('[name=password]').value = 'pw';
  await go();
  assert.match($('[role=alert]').textContent, /don’t match/);
  ok = true;
  const input = $('[name=password]');
  await go();
  assert.equal(input.value, '');
  assert.match($('h1').textContent, /good standing/);
});

test('goes back to sign-in when the session ends, and offers a retry on other errors', async () => {
  await open('agents', { agents: fail(401) });
  assert.match(text(), /You were signed out/);
  await open('agents', { agents: fail(500, 'Internal server error') });
  assert.match(text(), /didn’t load/);
  assert.ok(button('Try again'));
});

test('the headline names what needs attention', () => {
  const a = (health, name = 'x') => ({ health, name });
  assert.equal(headline([]), 'No agents yet');
  assert.equal(headline([a('revoked')]), 'All your agents are revoked');
  assert.equal(headline([a('good'), a('good'), a('revoked')]), 'All 2 agents are in good standing');
  assert.equal(headline([a('good')]), 'Your agent is in good standing');
  assert.equal(headline([a('soon', 'bob'), a('good')]), 'bob needs a new seal soon');
  assert.equal(headline([a('soon'), a('soon')]), '2 agents need a new seal soon');
  assert.equal(headline([a('refused', 'bob'), a('soon')]), 'bob is being refused');
  assert.equal(headline([a('refused'), a('refused')]), '2 agents are being refused');
});

test('revoking asks for the password, shows an error, and can be called off', async () => {
  let right = false;
  await open(`agent-${ID.slice(4)}`, {
    revokeAgent: async () => {
      if (!right) throw Object.assign(new Error('That password is not right'), { status: 403 });
      return {};
    },
  });
  button('Revoke this agent').click();
  assert.match($('dialog').textContent, /for good/);
  button('Keep it').click();
  assert.equal($('dialog'), null);
  assert.ok(!calls.some(([k]) => k === 'revokeAgent'));

  button('Revoke this agent').click();
  assert.equal($('dialog [type=password]').required, true);
  $('dialog [type=password]').value = 'pw';
  await submit();
  assert.match($('dialog [role=alert]').textContent, /not right/);
  right = true;
  await submit();
  assert.equal($('dialog'), null);
  assert.deepEqual(calls.filter(([k]) => k === 'revokeAgent').at(-1), [
    'revokeAgent',
    ID,
    { reason: '', password: 'pw' },
  ]);
});

test('a swapped key is made here, proves itself, and only its public half is sent', async () => {
  await open(`agent-${ID.slice(4)}`);
  button('Give it a new key').click();
  $('#overlap').value = '0';
  await submit();
  const [secret, pub] = $$('dialog textarea').map((t) => t.value);
  assert.ok(
    !calls.some(([k]) => k === 'rotateAgentKey'),
    'nothing changes before the key is saved'
  );
  assert.equal(
    lib.publicKeyFromPrivate(secret),
    pub,
    'the private key is in the form the library reads'
  );
  assert.equal($('#saved').required, true);
  $('dialog [type=password]').value = 'pw';
  await submit();
  const [, id, sent] = calls.find(([k]) => k === 'rotateAgentKey');
  assert.equal(id, ID);
  assert.deepEqual(Object.keys(sent).sort(), ['overlapSeconds', 'password', 'proof', 'publicKey']);
  assert.equal(sent.overlapSeconds, 0);
  assert.equal(
    sent.proof,
    lib.signRotation(ID, pub, 'ab'.repeat(32), secret),
    'the server accepts this proof'
  );
  assert.ok(!JSON.stringify(calls).includes(secret));
  assert.ok(!dom.window.document.documentElement.outerHTML.includes(secret));
});

test('stops an old key, replaces the API key, and signs out everywhere', async () => {
  await open(`agent-${ID.slice(4)}`);
  button('Stop it now').click();
  $('dialog [type=password]').value = 'pw';
  await submit();
  assert.deepEqual(calls.find(([k]) => k === 'revokeAgentKey').slice(1, 3), [ID, 'o'.repeat(43)]);

  await open('account');
  button('Replace the API key').click();
  $('dialog [type=password]').value = 'pw';
  await submit();
  assert.equal($('dialog textarea').value, 'sg_new_secret');
  await submit();
  assert.ok(text().includes('sg_new_secr…'));
  button('Sign out everywhere').click();
  await submit();
  assert.ok($('.signin'));
});

test('filters and pages the gate log, and tells a non-operator what is missing', async () => {
  const page = (id, more) =>
    gate({
      scope: 'own',
      server: null,
      more,
      entries: [{ ...gate().entries[0], id, path: `/${id}` }],
    });
  await open('gate', { gate: async ({ after }) => (after ? page('e2', false) : page('e1', true)) });
  assert.match(text(), /DASHBOARD_OPERATOR_IDS/);
  button('Show more').click();
  await tick();
  assert.ok(text().includes('/e1') && text().includes('/e2'));
  assert.equal(button('Show more'), undefined);
  button('Refused').click();
  await tick();
  button('24 hours').click();
  await tick();
  assert.deepEqual(calls.at(-1), ['gate', { range: '24h', outcome: 'refused' }]);
});

test('a refused request is only ever a claim', async () => {
  const claim = {
    ...gate().entries[0],
    reason: 'agent-signature',
    agentId: ID,
    agentName: 'deploy-bot',
  };
  await open('gate', {
    gate: async () =>
      gate({
        mode: 'monitor',
        entries: [claim, { ...claim, id: 'e2', outcome: 'PASSED' }],
        server: { replayStore: 'memory' },
      }),
  });
  const names = $$('.entry-main b').map((b) => b.textContent);
  assert.deepEqual(names, ['Claimed to be deploy-bot', 'deploy-bot']);
  assert.match(text(), /monitor mode/);
  assert.match(text(), /REDIS_URL/);
});

test('chart columns hold every count once, on the reader’s clock', () => {
  const now = new Date(2026, 10, 3, 15, 20);
  for (const [range, hours] of [
    ['24h', 24],
    ['7d', 168],
    ['30d', 720],
  ]) {
    const from = new Date(now);
    from.setMinutes(0, 0, 0);
    from.setTime(from.getTime() - (hours - 1) * HOUR);
    const points = Array.from({ length: hours }, (_, i) => ({
      hour: new Date(from.getTime() + i * HOUR).toISOString(),
      passed: 1,
      refused: 2,
    }));
    const cols = chart.buckets(points, range, from.toISOString(), now);
    assert.equal(
      cols.reduce((n, c) => n + c.passed, 0),
      hours,
      range
    );
    assert.equal(
      cols.reduce((n, c) => n + c.refused, 0),
      hours * 2,
      range
    );
  }
  for (const max of [1, 3, 4, 7, 12, 99, 101, 2500, 12345]) {
    const t = chart.ticks(max);
    assert.ok(t.at(-1) >= max && t.length <= 6 && t.every(Number.isInteger), `${max}: ${t}`);
  }
});

test('the chart reads out by keyboard and has a table', async () => {
  await open('gate');
  const svg = $('svg.chart');
  svg.dispatchEvent(
    new dom.window.KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true })
  );
  assert.equal($('.tip').hidden, false);
  assert.match($('.tip').textContent, /5 passed7 refused/);
  svg.dispatchEvent(new dom.window.Event('blur'));
  assert.equal($('.tip').hidden, true);
  assert.equal($$('.gate-chart tbody tr').length, 1);
});

test('sites: hostile visit text stays text, and adding one asks for the password', async () => {
  await open('sites', {
    sites: async () => ({
      sites: [{ id: 's1', name: EVIL, createdAt: iso() }],
      visits: [
        {
          siteId: 's1',
          at: iso(),
          outcome: 'WOULD_REFUSE',
          reason: EVIL,
          method: 'GET',
          path: EVIL,
          agentName: EVIL,
          agentDomain: null,
        },
      ],
    }),
  });
  assert.ok(text().includes(EVIL));
  assert.ok(text().includes('Would be refused'));
  assert.equal($$('#app img, #app script').length, 0);
  assert.equal(globalThis.hacked, undefined);
  button('Add a site').click();
  await tick();
  assert.ok($('dialog input[type="password"]'));
});
