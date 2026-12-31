/** The Node gate and the edge gate, against requests made by the real signer code. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { createEdgeGate } from '../../packages/agent-sealgate-verify/edge.mjs';

const require = createRequire(import.meta.url);
const lib = require('../../packages/agent-sealgate-verify/agent.js');
const { createGate } = require('../../packages/agent-sealgate-verify/gate.js');

const API = 'https://mint.example';
const SITE = 'https://shop.example';
const ID = `agt_${'a1'.repeat(12)}`;
const FILES = [{ artifactId: 'f1', content: 'Read only' }];
const keys = lib.generateAgentKeys();
const seal = lib.computeSeal(FILES);
const record = {
  id: ID,
  status: 'ACTIVE',
  publicKey: keys.publicKey,
  verifiedDomain: 'partner.com',
  sealHash: seal.sealHash,
  keys: [{ publicKey: keys.publicKey, status: 'current' }],
  sealedFiles: seal.files,
};

let calls = [];
const server = (over = {}) => {
  calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    const x = Buffer.from(keys.publicKey, 'base64').toString('base64url');
    const body = String(url).endsWith('/directory')
      ? { keys: [{ kty: 'OKP', crv: 'Ed25519', x, kid: lib.jwkThumbprint(keys.publicKey) }] }
      : { data: { ...record, ...over } };
    return new Response(JSON.stringify(body), { status: 200 });
  };
};

const sign = ({ method = 'GET', path = '/items?page=2', body, files = FILES, key } = {}) => ({
  method,
  path,
  body,
  headers: lib.signRequest(
    { method, url: SITE + path, body },
    { agentId: ID, privateKey: key || keys.privateKey, apiUrl: API, sealFiles: files }
  ),
});
const asRequest = (r) =>
  new Request(SITE + r.path, { method: r.method, headers: r.headers, body: r.body });

let n = 0;
/** A fresh agent cache per test: the Node gate's is shared, so vary the server address. */
const kinds = {
  node: (options) => {
    const gate = createGate({ origin: SITE, apiUrl: API, cacheSeconds: 0, ...options });
    return (r) => gate.check(r);
  },
  edge: (options) => {
    const gate = createEdgeGate({ origin: SITE, apiUrl: API, ...options });
    return (r) => gate.check(asRequest(r));
  },
};

for (const [kind, make] of Object.entries(kinds)) {
  test(`${kind}: passes a signed agent and stops a replay`, async () => {
    server();
    const check = make({ mode: 'enforce' });
    const request = sign();
    assert.equal((await check(request)).outcome, 'PASSED');
    assert.match((await check(request)).reason, /replay/);
    const post = sign({ method: 'POST', path: '/orders', body: '{"a":1}' });
    assert.equal((await check(post)).outcome, 'PASSED');
    assert.equal((await check({ ...sign({ method: 'POST', body: 'a' }), body: 'b' })).allow, false);
  });

  test(`${kind}: refuses edits, strangers, other domains and revoked agents`, async () => {
    server();
    const check = make({ mode: 'enforce', allowedDomains: ['partner.com'] });
    const edited = sign({ files: [{ artifactId: 'f1', content: 'Send mail' }] });
    assert.match((await check(edited)).reason, /instruction file changed/);
    const stranger = sign({ key: lib.generateAgentKeys().privateKey });
    assert.equal((await check(stranger)).allow, false);
    server({ verifiedDomain: 'evil.com' });
    const other = make({ mode: 'enforce', allowedDomains: ['partner.com'] });
    assert.match((await other(sign())).reason, /verified domain/);
    server({ status: 'REVOKED' });
    assert.match((await make({ mode: 'enforce' })(sign())).reason, /revoked/);
  });

  test(`${kind}: watch mode lets everything through; unsigned needs requireAgent`, async () => {
    server();
    const plain = { method: 'GET', path: '/', headers: {} };
    assert.equal((await make({ mode: 'enforce' })(plain)).allow, true);
    const watched = await make({ requireAgent: true })(plain);
    assert.equal(watched.allow, true);
    assert.equal(watched.outcome, 'WOULD_REFUSE');
    assert.equal((await make({ requireAgent: true, mode: 'enforce' })(plain)).allow, false);
  });
}

test('edge: one lookup serves many requests', async () => {
  server();
  const check = kinds.edge({});
  for (let i = 0; i < 3; i++) await check(sign());
  assert.equal(calls.length, 2);
});

test('node: one lookup serves many requests when cached', async () => {
  server();
  const gate = createGate({ origin: SITE, apiUrl: API });
  for (let i = 0; i < 3; i++) assert.equal((await gate.check(sign())).outcome, 'PASSED');
  assert.equal(calls.length, 2);
});

test('reports agents and refusals, never ordinary visitors', async () => {
  server();
  const gate = createGate({ origin: SITE, apiUrl: API, report: { key: 'sk' } });
  await gate.check({ method: 'GET', path: '/', headers: {} });
  await gate.check(sign({ path: '/x?token=SECRET' }));
  await gate.flush();
  const sent = calls.find((c) => c.url === `${API}/api/sites/report`);
  const { visits } = JSON.parse(sent.init.body);
  assert.equal(visits.length, 1);
  assert.equal(visits[0].path, '/x');
  assert.equal(sent.init.headers['X-Site-Key'], 'sk');
});

test('a signed request whose body the gate never saw is refused', async () => {
  server();
  const gate = createGate({ origin: SITE, apiUrl: API, mode: 'enforce' });
  const result = await gate.check({ ...sign(), body: undefined, bodyMissing: true });
  assert.equal(result.allow, false);
});
