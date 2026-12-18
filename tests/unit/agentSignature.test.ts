/**
 * Agent identity protocol: seal helpers, key helpers and the Web Bot Auth
 * request parser. Requests are signed with the published library
 * (packages/agent-sealgate-verify/agent.js) and parsed by the server code, so the
 * two implementations are checked against each other.
 */
import crypto from 'crypto';
import {
  buildSignatureBase,
  computeSealHash,
  contentDigestMatches,
  contentHash,
  decodePublicKey,
  jwkThumbprint,
  MemoryNonceStore,
  parseAgentRequest,
  parseStringDictionary,
  publicJwk,
  registrationMessage,
  resealMessage,
  verifyEd25519,
} from '../../src/utils/agentSignature';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const lib = require('../../packages/agent-sealgate-verify/agent');

const API = 'https://mint.example';
const AGENT_ID = 'agt_0123456789abcdef01234567';
const SEAL = computeSealHash([{ artifactId: 'a1', contentHash: contentHash('instructions') }]);
const NOW = 1_800_000_000_000;

function signed(
  req: { method: string; url: string; headers?: Record<string, string>; body?: string },
  keys = lib.generateAgentKeys(),
  extra: Record<string, unknown> = {}
) {
  const headers = lib.signRequest(req, {
    agentId: AGENT_ID,
    privateKey: keys.privateKey,
    apiUrl: API,
    sealHash: SEAL,
    now: NOW,
    ...extra,
  });
  return { req: { ...req, headers: { ...(req.headers ?? {}), ...headers } }, keys };
}

describe('seal helpers', () => {
  it('hashes the exact bytes', () => {
    expect(contentHash('a')).toBe(crypto.createHash('sha256').update('a').digest('hex'));
    expect(contentHash('a\r\n')).not.toBe(contentHash('a\n'));
  });

  it('is independent of order and matches the library', () => {
    const a = { artifactId: 'b', contentHash: contentHash('1') };
    const b = { artifactId: 'a', contentHash: contentHash('2') };
    expect(computeSealHash([a, b])).toBe(computeSealHash([b, a]));
    expect(computeSealHash([a, b])).toBe(lib.computeSeal([a, b]).sealHash);
  });

  it('rejects empty, duplicate and malformed input', () => {
    expect(() => computeSealHash([])).toThrow('at least one');
    const e = { artifactId: 'x', contentHash: contentHash('1') };
    expect(() => computeSealHash([e, e])).toThrow('Duplicate');
    expect(() => computeSealHash([{ artifactId: 'x', contentHash: 'nothex' }])).toThrow('Bad content hash');
  });

  it('builds the registration and reseal messages the library signs', () => {
    const d = { publicKey: 'pk', owner: 'Owner', name: 'bot', sealHash: SEAL };
    expect(registrationMessage(d)).toBe(lib.registrationMessage(d));
    expect(resealMessage(AGENT_ID, SEAL)).toBe(lib.resealMessage(AGENT_ID, SEAL));
  });
});

describe('key helpers', () => {
  it('matches the RFC 8037 Appendix A.3 thumbprint', () => {
    const x = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';
    const pk = Buffer.from(x, 'base64url').toString('base64');
    expect(jwkThumbprint(pk)).toBe('kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
    expect(lib.jwkThumbprint(pk)).toBe('kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
    expect(publicJwk(pk)).toEqual({ kty: 'OKP', crv: 'Ed25519', x, kid: jwkThumbprint(pk) });
  });

  it('rejects keys that are not 32 bytes of base64', () => {
    expect(decodePublicKey('not base64!')).toBeNull();
    expect(decodePublicKey(Buffer.alloc(31).toString('base64'))).toBeNull();
    expect(decodePublicKey(123 as unknown as string)).toBeNull();
    expect(jwkThumbprint('short')).toBeNull();
    expect(publicJwk('short')).toBeNull();
  });

  it('verifies Ed25519 signatures made by the library', () => {
    const keys = lib.generateAgentKeys();
    expect(lib.publicKeyFromPrivate(keys.privateKey)).toBe(keys.publicKey);
    const d = { publicKey: keys.publicKey, owner: 'O', name: 'N', sealHash: SEAL };
    const proof = lib.signRegistration(d, keys.privateKey);
    expect(verifyEd25519(keys.publicKey, registrationMessage(d), proof)).toBe(true);
    expect(verifyEd25519(keys.publicKey, Buffer.from(registrationMessage(d)), proof)).toBe(true);
    expect(verifyEd25519(keys.publicKey, 'other', proof)).toBe(false);
    expect(verifyEd25519(keys.publicKey, 'other', 'AAAA')).toBe(false);
    expect(verifyEd25519('bad', 'other', proof)).toBe(false);
    const reseal = lib.signReseal(AGENT_ID, SEAL, keys.privateKey);
    expect(verifyEd25519(keys.publicKey, resealMessage(AGENT_ID, SEAL), reseal)).toBe(true);
  });

  it('returns false when the key is rejected by node:crypto', () => {
    // 32 bytes that are not a valid curve point on some platforms still parse;
    // force the error path with a mocked createPublicKey instead.
    const spy = jest.spyOn(crypto, 'createPublicKey').mockImplementationOnce(() => {
      throw new Error('bad key');
    });
    expect(verifyEd25519(Buffer.alloc(32).toString('base64'), 'm', Buffer.alloc(64).toString('base64'))).toBe(false);
    spy.mockRestore();
  });
});

describe('parseAgentRequest', () => {
  const GET = { method: 'GET', url: 'https://api.example/v1/items?x=1' };
  const POST = { method: 'POST', url: 'https://api.example/v1/items', body: '{"a":1}' };

  it('accepts a GET and a POST signed by the library and the signature verifies', () => {
    for (const r of [GET, POST]) {
      const { req, keys } = signed(r);
      const parsed = parseAgentRequest(req, { now: NOW });
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) return;
      expect(parsed.value.keyid).toBe(lib.jwkThumbprint(keys.publicKey));
      expect(parsed.value.signatureAgent).toBe(`${API}/api/agents/${AGENT_ID}/directory`);
      expect(parsed.value.sealHash).toBe(SEAL);
      expect(verifyEd25519(keys.publicKey, parsed.value.signatureBase, parsed.value.signature)).toBe(true);
      // The library's own parser agrees
      expect(lib.parseAgentRequest(req, { now: NOW })).toEqual(parsed);
    }
  });

  it('accepts a Buffer body and array header values', () => {
    const { req } = signed(POST);
    const parsed = parseAgentRequest({ ...req, body: Buffer.from(POST.body) }, { now: NOW });
    expect(parsed.ok).toBe(true);
    const headers = { ...req.headers, 'Agent-Seal': [SEAL] as unknown as string };
    expect(parseAgentRequest({ ...req, headers }, { now: NOW }).ok).toBe(true);
  });

  function errorFor(req: Parameters<typeof parseAgentRequest>[0], opts = {}): string {
    const r = parseAgentRequest(req, { now: NOW, ...opts });
    return r.ok ? 'ok' : r.error;
  }

  function withHeader(req: { headers: Record<string, string> }, name: string, value?: string) {
    const headers = { ...req.headers };
    if (value === undefined) delete headers[name];
    else headers[name] = value;
    return { ...req, headers } as Parameters<typeof parseAgentRequest>[0];
  }

  it('rejects an unsigned request', () => {
    expect(errorFor({ ...GET, headers: {} })).toBe('Request is not signed');
  });

  it('needs exactly one web-bot-auth signature', () => {
    const { req } = signed(GET);
    const input = req.headers['Signature-Input'];
    expect(errorFor(withHeader(req, 'Signature-Input', input.replace('web-bot-auth', 'other')))).toBe(
      'Expected exactly one web-bot-auth signature'
    );
    expect(
      errorFor(withHeader(req, 'Signature-Input', `${input}, ${input.replace('sig1=', 'sig2=')}`))
    ).toBe('Expected exactly one web-bot-auth signature');
    expect(errorFor(withHeader(req, 'Signature-Input', 'sig1=garbage'))).toBe(
      'Expected exactly one web-bot-auth signature'
    );
    expect(errorFor(withHeader(req, 'Signature-Input', input.replace('"@method"', '@method')))).toBe(
      'Expected exactly one web-bot-auth signature'
    );
    expect(errorFor(withHeader(req, 'Signature-Input', `${input};junk`))).toBe(
      'Expected exactly one web-bot-auth signature'
    );
  });

  it('needs a matching Signature label', () => {
    const { req } = signed(GET);
    expect(errorFor(withHeader(req, 'Signature', req.headers.Signature.replace('sig1=', 'sig9=')))).toBe(
      'Signature header has no matching label'
    );
  });

  it('checks the alg, keyid, nonce and times', () => {
    const { req } = signed(GET);
    const input = req.headers['Signature-Input'];
    const set = (v: string) => withHeader(req, 'Signature-Input', v);
    expect(errorFor(set(input.replace('alg="ed25519"', 'alg="rsa-pss-sha512"')))).toBe(
      'Signature algorithm must be ed25519'
    );
    expect(errorFor(set(input.replace(/keyid="[^"]+"/, 'keyid="agt_x"')))).toBe(
      'Signature keyid must be a JWK SHA-256 thumbprint'
    );
    expect(errorFor(set(input.replace(/nonce="[^"]+"/, 'nonce="short"')))).toBe(
      'Signature needs a nonce of 16 to 128 characters'
    );
    expect(errorFor(set(input.replace(/;expires=\d+/, '')))).toBe('Signature needs created and expires');
    expect(errorFor(req, { now: NOW - 120_000 })).toBe('Signature was created in the future');
    expect(errorFor(req, { now: NOW + 600_000 })).toBe('Signature has expired');
    expect(errorFor(req, { maxAgeSeconds: 30 })).toBe('Signature lifetime must be at most 30 seconds');
    const created = Math.floor(NOW / 1000);
    expect(errorFor(set(input.replace(/;expires=\d+/, `;expires=${created}`)))).toBe(
      'Signature lifetime must be at most 300 seconds'
    );
  });

  it('needs an absolute URL', () => {
    const { req } = signed(GET);
    expect(errorFor({ ...req, url: '/v1/items' })).toBe('Request URL is not absolute');
  });

  it('needs the required components to be covered', () => {
    const { req } = signed(POST);
    const input = req.headers['Signature-Input'];
    const set = (v: string) => withHeader(req, 'Signature-Input', v);
    expect(errorFor(set(input.replace('"@authority" ', '')))).toBe('Signature must cover @authority');
    expect(errorFor(set(input.replace(' "content-digest"', '')))).toBe('Signature must cover content-digest');
    expect(errorFor({ ...req, url: `${req.url}?q=1` })).toBe('Signature must cover @query');
    expect(errorFor(set(input.replace('"signature-agent";key="sig1"', '"signature-agent"')))).toBe(
      'Signature must cover signature-agent;key="sig1"'
    );
  });

  it('needs a Signature-Agent member, a matching digest and a seal', () => {
    const { req } = signed(POST);
    expect(errorFor(withHeader(req, 'Signature-Agent', 'other="https://x"'))).toBe(
      'Signature-Agent header has no member for this signature'
    );
    expect(errorFor(withHeader(req, 'Signature-Agent'))).toBe(
      'Signature-Agent header has no member for this signature'
    );
    expect(errorFor({ ...req, body: '{"a":2}' })).toBe('Body does not match Content-Digest');
    expect(errorFor(withHeader(req, 'Content-Digest'))).toBe('Body does not match Content-Digest');
    expect(errorFor(withHeader(req, 'Agent-Seal', 'nope'))).toBe('Agent-Seal header is missing or malformed');
    expect(errorFor(withHeader(req, 'Agent-Seal'))).toBe('Agent-Seal header is missing or malformed');
  });

  it('refuses a covered header that is not present', () => {
    const { req } = signed(GET, undefined, {});
    const input = req.headers['Signature-Input'].replace('"agent-seal"', '"agent-seal" "x-missing"');
    expect(errorFor(withHeader(req, 'Signature-Input', input))).toBe(
      'Signature covers a component that is not present'
    );
  });
});

describe('buildSignatureBase', () => {
  const req = {
    method: 'get',
    url: 'https://Api.Example/p',
    headers: { 'X-One': ' v ', D: 'k="v"' },
  };

  it('builds derived and header components', () => {
    expect(
      buildSignatureBase(req, [{ name: '@method' }, { name: '@authority' }, { name: '@query' }, { name: 'x-one' }], '()')
    ).toBe('"@method": GET\n"@authority": api.example\n"@query": ?\n"x-one": v\n"@signature-params": ()');
    expect(buildSignatureBase(req, [{ name: 'd', key: 'k' }], '()')).toBe('"d";key="k": "v"\n"@signature-params": ()');
  });

  it('returns null for components it cannot produce', () => {
    expect(buildSignatureBase({ ...req, url: 'nope' }, [], '()')).toBeNull();
    expect(buildSignatureBase(req, [{ name: '@target-uri' }], '()')).toBeNull();
    expect(buildSignatureBase(req, [{ name: '@method', key: 'x' }], '()')).toBeNull();
    expect(buildSignatureBase(req, [{ name: 'missing', key: 'x' }], '()')).toBeNull();
    expect(buildSignatureBase(req, [{ name: 'd', key: 'other' }], '()')).toBeNull();
  });
});

describe('dictionaries and digests', () => {
  it('parses string dictionaries with escapes and skips other members', () => {
    const d = parseStringDictionary('a="x", b="q\\"t", c=1, d="(x,y)"');
    expect(d.get('a')).toBe('x');
    expect(d.get('b')).toBe('q"t');
    expect(d.has('c')).toBe(false);
    expect(d.get('d')).toBe('(x,y)');
  });

  it('checks Content-Digest', () => {
    const digest = `sha-256=:${crypto.createHash('sha256').update('hi').digest('base64')}:`;
    expect(contentDigestMatches(digest, 'hi')).toBe(true);
    expect(contentDigestMatches(digest, Buffer.from('hi'))).toBe(true);
    expect(contentDigestMatches(digest, 'ho')).toBe(false);
    expect(contentDigestMatches('sha-512=:AAAA:', 'hi')).toBe(false);
    const empty = `sha-256=:${crypto.createHash('sha256').update('').digest('base64')}:`;
    expect(contentDigestMatches(empty, undefined)).toBe(true);
  });
});

describe('MemoryNonceStore', () => {
  it('refuses a nonce until it expires', async () => {
    const store = new MemoryNonceStore();
    expect(await store.checkAndStore('n', 60)).toBe(true);
    expect(await store.checkAndStore('n', 60)).toBe(false);
    expect(await store.checkAndStore('m', 0)).toBe(true);
    expect(await store.checkAndStore('m', 60)).toBe(true);
  });

  it('prunes expired entries when it grows large', async () => {
    const store = new MemoryNonceStore();
    for (let i = 0; i <= 10_001; i++) await store.checkAndStore(`k${i}`, 0);
    expect(await store.checkAndStore('fresh', 60)).toBe(true);
    expect((store as unknown as { seen: Map<string, number> }).seen.size).toBeLessThan(10);
  });
});
