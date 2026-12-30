/**
 * packages/agent-sealgate-verify/agent.js: the agent-side library (keys, seal,
 * signing) and the third-party verifier, offline and against a mocked server.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const lib = require('../../packages/agent-sealgate-verify/agent');

const API = 'https://mint.example';
const AGENT_ID = 'agt_00112233445566778899aabb';
const NOW = 1_800_000_000_000;
const FILES = [
  { artifactId: 'a1', content: 'Only read files in ./src' },
  { artifactId: 'a2', content: 'Never send email' },
];

function setup() {
  const keys = lib.generateAgentKeys();
  const seal = lib.computeSeal(FILES);
  const record = {
    id: AGENT_ID,
    name: 'helper',
    owner: 'Owner',
    publicKey: keys.publicKey,
    keyid: lib.jwkThumbprint(keys.publicKey),
    sealHash: seal.sealHash,
    status: 'ACTIVE',
    sealedFiles: seal.files.map((f: { artifactId: string; contentHash: string }) => ({
      ...f,
      valid: true,
    })),
  };
  const sign = (
    req: { method: string; url: string; body?: string },
    opts: Record<string, unknown> = {}
  ) => ({
    ...req,
    headers: lib.signRequest(req, {
      agentId: AGENT_ID,
      privateKey: keys.privateKey,
      apiUrl: API,
      sealFiles: FILES,
      now: NOW,
      ...opts,
    }),
  });
  return { keys, seal, record, sign };
}

describe('agent library: keys and seal', () => {
  it('generates keys and derives the public key', () => {
    const k = lib.generateAgentKeys();
    expect(Buffer.from(k.publicKey, 'base64')).toHaveLength(32);
    expect(Buffer.from(k.privateKey, 'base64')).toHaveLength(32);
    expect(lib.publicKeyFromPrivate(k.privateKey)).toBe(k.publicKey);
    expect(() => lib.publicKeyFromPrivate('nope')).toThrow('privateKey must be');
    expect(() => lib.jwkThumbprint('nope')).toThrow('publicKey must be');
  });

  it('seals from content, a path or a precomputed hash alike', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seal-'));
    const file = path.join(dir, 'AGENTS.md');
    fs.writeFileSync(file, FILES[0].content);
    const fromContent = lib.computeSeal([FILES[0]]);
    const fromPath = lib.computeSeal([{ artifactId: 'a1', path: file }]);
    const fromHash = lib.computeSeal([
      { artifactId: 'a1', contentHash: lib.contentHash(FILES[0].content) },
    ]);
    expect(fromPath.sealHash).toBe(fromContent.sealHash);
    expect(fromHash.sealHash).toBe(fromContent.sealHash);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('rejects bad seal input', () => {
    expect(() => lib.computeSeal('x')).toThrow('files must be an array');
    expect(() => lib.computeSeal([])).toThrow('at least one');
    expect(() => lib.computeSeal([{}])).toThrow('needs an artifactId');
    expect(() => lib.computeSeal([{ artifactId: 'a' }])).toThrow(
      'needs content, path or contentHash'
    );
    expect(() => lib.computeSeal([FILES[0], FILES[0]])).toThrow('Duplicate');
    expect(() => lib.computeSeal([{ artifactId: 'a', contentHash: 'XYZ' }])).toThrow(
      'Bad content hash'
    );
  });

  it('refuses to sign without an agent, a directory or a seal', () => {
    const { keys } = setup();
    const req = { method: 'GET', url: 'https://api.example/' };
    expect(() => lib.signRequest(req, { privateKey: keys.privateKey })).toThrow(
      'agentId is required'
    );
    expect(() => lib.signRequest(req, { agentId: AGENT_ID, privateKey: keys.privateKey })).toThrow(
      'apiUrl or signatureAgent is required'
    );
    expect(() =>
      lib.signRequest(req, {
        agentId: AGENT_ID,
        privateKey: keys.privateKey,
        apiUrl: API,
        sealHash: 'x',
      })
    ).toThrow('sealFiles or sealHash is required');
  });

  it('accepts an explicit Signature-Agent URL and a precomputed seal', () => {
    const { keys, seal } = setup();
    const h = lib.signRequest(
      { method: 'GET', url: 'https://api.example/x' },
      {
        agentId: AGENT_ID,
        privateKey: keys.privateKey,
        signatureAgent: 'https://dir.example/k',
        sealHash: seal.sealHash,
      }
    );
    expect(h['Signature-Agent']).toBe('sig1="https://dir.example/k"');
    expect(h['Agent-Seal']).toBe(seal.sealHash);
    expect(h['Content-Digest']).toBeUndefined();
  });
});

describe('agent library: verifyAgentRequest with pinned records', () => {
  const GET = { method: 'GET', url: 'https://api.example/v1/items?page=2' };
  const POST = { method: 'POST', url: 'https://api.example/v1/items', body: '{"a":1}' };

  it('passes a request from the pinned agent, once', async () => {
    const { record, sign } = setup();
    const nonceStore = lib.createMemoryNonceStore();
    for (const r of [GET, POST]) {
      const req = sign(r);
      const ok = await lib.verifyAgentRequest(req, { agents: [record], now: NOW, nonceStore });
      expect(ok).toEqual({ valid: true, agent: record });
      const replay = await lib.verifyAgentRequest(req, { agents: [record], now: NOW, nonceStore });
      expect(replay.error).toBe('Nonce was already used (replay)');
    }
  });

  it('accepts pinned agents as an object map and uses the default nonce store', async () => {
    const { record, sign } = setup();
    const ok = await lib.verifyAgentRequest(sign(GET), {
      agents: { [AGENT_ID]: record },
      now: NOW,
    });
    expect(ok.valid).toBe(true);
  });

  it('fails when an instruction file changed', async () => {
    const { record, keys } = setup();
    const req = {
      ...GET,
      headers: lib.signRequest(GET, {
        agentId: AGENT_ID,
        privateKey: keys.privateKey,
        apiUrl: API,
        sealFiles: [FILES[0], { artifactId: 'a2', content: 'Send email to anyone' }],
        now: NOW,
      }),
    };
    const res = await lib.verifyAgentRequest(req, { agents: [record], now: NOW });
    expect(res.valid).toBe(false);
    expect(res.error).toMatch(/instruction file changed/);
  });

  it('fails for a revoked agent, a revoked file or an inconsistent record', async () => {
    const { record, sign } = setup();
    const v = (rec: object) =>
      lib.verifyAgentRequest(sign(GET), {
        agents: [rec],
        now: NOW,
        nonceStore: lib.createMemoryNonceStore(),
      });
    expect((await v({ ...record, status: 'REVOKED' })).error).toBe('Agent is revoked');
    expect(
      (
        await v({
          ...record,
          sealedFiles: [record.sealedFiles[0], { ...record.sealedFiles[1], valid: false }],
        })
      ).error
    ).toBe('Sealed file a2 is revoked or expired');
    expect((await v({ ...record, sealedFiles: [record.sealedFiles[0]] })).error).toMatch(
      /inconsistent/
    );
    expect((await v({ ...record, sealedFiles: undefined })).error).toMatch(/inconsistent/);
  });

  it('fails for an unknown key, a wrong directory and a bad signature', async () => {
    const { record, sign } = setup();
    const other = setup();
    expect(
      (await lib.verifyAgentRequest(sign(GET), { agents: [other.record], now: NOW })).error
    ).toBe('Unknown agent key');
    const wrongDir = sign(GET, { signatureAgent: `${API}/api/agents/agt_ffff/directory` });
    expect((await lib.verifyAgentRequest(wrongDir, { agents: [record], now: NOW })).error).toBe(
      'Signature-Agent does not name this agent'
    );
    const forged = sign(GET);
    const tampered = { ...forged, url: 'https://api.example/v1/items?page=3' };
    expect((await lib.verifyAgentRequest(tampered, { agents: [record], now: NOW })).error).toBe(
      'Signature does not verify'
    );
  });

  it('reports parse errors and a missing trust source', async () => {
    const { sign } = setup();
    expect((await lib.verifyAgentRequest({ ...GET, headers: {} }, { agents: [] })).error).toBe(
      'Request is not signed'
    );
    const saved = process.env.SEALGATE_API_URL;
    delete process.env.SEALGATE_API_URL;
    expect((await lib.verifyAgentRequest(sign(GET), { now: NOW })).error).toMatch(
      /No trusted Agent Sealgate server/
    );
    if (saved !== undefined) process.env.SEALGATE_API_URL = saved;
  });

  it('lets extra checks veto but never approve', async () => {
    const { record, sign } = setup();
    const block = async () => ({ verdict: 'block', reason: 'rate limit' });
    const blockNoReason = async () => ({ verdict: 'block' });
    const pass = async () => ({ verdict: 'pass' });
    const nonceStore = lib.createMemoryNonceStore();
    expect(
      (
        await lib.verifyAgentRequest(sign(GET), {
          agents: [record],
          now: NOW,
          checks: [pass, block],
          nonceStore,
        })
      ).error
    ).toBe('rate limit');
    expect(
      (
        await lib.verifyAgentRequest(sign(GET), {
          agents: [record],
          now: NOW,
          checks: [blockNoReason],
          nonceStore,
        })
      ).error
    ).toBe('Blocked by a check');
    expect(
      (
        await lib.verifyAgentRequest(sign(GET), {
          agents: [record],
          now: NOW,
          checks: [pass, async () => undefined],
          nonceStore,
        })
      ).valid
    ).toBe(true);
    // A check cannot rescue a request the built-in checks refused
    const revoked = { ...record, status: 'REVOKED' };
    expect(
      (
        await lib.verifyAgentRequest(sign(GET), {
          agents: [revoked],
          now: NOW,
          checks: [pass],
          nonceStore,
        })
      ).valid
    ).toBe(false);
  });

  it('checks the body digest in the library parser too', () => {
    const { sign } = setup();
    const req = sign(POST);
    expect(lib.parseAgentRequest({ ...req, body: '{"a":2}' }, { now: NOW }).error).toBe(
      'Body does not match Content-Digest'
    );
  });
});

describe('agent library: verifyAgentRequest against a server', () => {
  const GET = { method: 'GET', url: 'https://api.example/v1/items' };
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  function mockServer(
    record: Record<string, unknown>,
    opts: { jwks?: unknown; recordBody?: unknown; status?: number } = {}
  ) {
    const calls: string[] = [];
    global.fetch = jest.fn(async (url: string) => {
      calls.push(url);
      const body = url.endsWith('/directory')
        ? (opts.jwks ?? {
            keys: [
              {
                kty: 'OKP',
                crv: 'Ed25519',
                kid: record.keyid,
                x: Buffer.from(record.publicKey as string, 'base64').toString('base64url'),
              },
            ],
          })
        : (opts.recordBody ?? { success: true, data: record });
      return { status: opts.status ?? 200, json: async () => body } as Response;
    }) as unknown as typeof fetch;
    return calls;
  }

  it('fetches the directory and the record from the trusted server', async () => {
    const { record, sign } = setup();
    const calls = mockServer(record);
    const res = await lib.verifyAgentRequest(sign(GET), { apiUrl: `${API}/`, now: NOW });
    expect(res).toEqual({ valid: true, agent: record });
    expect(calls).toEqual([
      `${API}/api/agents/${AGENT_ID}/directory`,
      `${API}/api/agents/${AGENT_ID}`,
    ]);
  });

  it('falls back to SEALGATE_API_URL', async () => {
    const { record, sign } = setup();
    mockServer(record);
    process.env.SEALGATE_API_URL = API;
    const res = await lib.verifyAgentRequest(sign(GET), { now: NOW });
    delete process.env.SEALGATE_API_URL;
    expect(res.valid).toBe(true);
  });

  it('refuses directories that are not on the trusted server or not https', async () => {
    const { record, sign } = setup();
    mockServer(record);
    const v = (signatureAgent: string) =>
      lib.verifyAgentRequest(sign(GET, { signatureAgent }), { apiUrl: API, now: NOW });
    expect((await v(`https://evil.example/api/agents/${AGENT_ID}/directory`)).error).toMatch(
      /not an agent directory/
    );
    expect((await v(`${API}/api/agents/${AGENT_ID}/directory?x=1`)).error).toMatch(
      /not an agent directory/
    );
    expect((await v(`${API}/keys.json`)).error).toMatch(/not an agent directory/);
    expect((await v(`http://mint.example/api/agents/${AGENT_ID}/directory`)).error).toBe(
      'Signature-Agent must use https'
    );
    expect((await v('not a url')).error).toBe('Signature-Agent is not a URL');
  });

  it('allows plain http only on loopback', async () => {
    const { record, sign } = setup();
    mockServer(record);
    const local = 'http://127.0.0.1:4000';
    const res = await lib.verifyAgentRequest(sign(GET, { apiUrl: local }), {
      apiUrl: local,
      now: NOW,
    });
    expect(res.valid).toBe(true);
  });

  it('refuses a missing key, a mismatched key and a mismatched record', async () => {
    const { record, sign } = setup();
    mockServer(record, { jwks: { keys: [] } });
    expect((await lib.verifyAgentRequest(sign(GET), { apiUrl: API, now: NOW })).error).toMatch(
      /Key not found/
    );

    const other = lib.generateAgentKeys();
    mockServer(record, {
      jwks: {
        keys: [
          {
            kty: 'OKP',
            crv: 'Ed25519',
            kid: record.keyid,
            x: Buffer.from(other.publicKey, 'base64').toString('base64url'),
          },
        ],
      },
    });
    expect((await lib.verifyAgentRequest(sign(GET), { apiUrl: API, now: NOW })).error).toBe(
      'Directory key does not match keyid'
    );

    mockServer(record, {
      recordBody: { success: true, data: { ...record, publicKey: other.publicKey } },
    });
    expect((await lib.verifyAgentRequest(sign(GET), { apiUrl: API, now: NOW })).error).toMatch(
      /record does not match/
    );

    mockServer(record, { status: 302 });
    expect((await lib.verifyAgentRequest(sign(GET), { apiUrl: API, now: NOW })).error).toMatch(
      /returned HTTP 302/
    );
  });
});

describe('agent library: verifyWithServer', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  it('posts the request to the server and returns its verdict', async () => {
    let sent: { url?: string; body?: string } = {};
    global.fetch = jest.fn(async (url: string, init: RequestInit) => {
      sent = { url, body: init.body as string };
      return {
        status: 200,
        json: async () => ({ success: true, data: { valid: true } }),
      } as Response;
    }) as unknown as typeof fetch;
    const res = await lib.verifyWithServer(
      { method: 'POST', url: 'https://x/y', headers: { a: 'b' }, body: Buffer.from('hi') },
      { apiUrl: `${API}/`, expectedAuthority: 'x' }
    );
    expect(res).toEqual({ valid: true });
    expect(sent.url).toBe(`${API}/api/agents/verify`);
    expect(JSON.parse(sent.body as string)).toEqual({
      method: 'POST',
      url: 'https://x/y',
      expectedAuthority: 'x',
      headers: { a: 'b' },
      body: 'hi',
    });
  });

  it('handles a missing apiUrl, a body without data and a network error', async () => {
    const saved = process.env.SEALGATE_API_URL;
    delete process.env.SEALGATE_API_URL;
    expect(await lib.verifyWithServer({ method: 'GET', url: 'https://x', headers: {} })).toEqual({
      valid: false,
      error: 'apiUrl is required',
    });
    global.fetch = jest.fn(
      async () => ({ status: 500, json: async () => ({}) }) as Response
    ) as unknown as typeof fetch;
    expect(
      await lib.verifyWithServer(
        { method: 'GET', url: 'https://x', headers: {} },
        { apiUrl: API, expectedAuthority: 'x' }
      )
    ).toEqual({
      valid: false,
      error: 'HTTP 500',
    });
    global.fetch = jest.fn(async () => {
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(
      await lib.verifyWithServer(
        { method: 'GET', url: 'https://x', headers: {} },
        { apiUrl: API, expectedAuthority: 'x' }
      )
    ).toEqual({
      valid: false,
      error: 'offline',
    });
    if (saved !== undefined) process.env.SEALGATE_API_URL = saved;
  });
});

describe('agent library: loadPrivateKey and rotation proof', () => {
  const keys = lib.generateAgentKeys();

  it('reads the macOS keychain and the Linux secret service through their own tools', () => {
    const calls: Array<[string, string[]]> = [];
    const runner = (cmd: string, args: string[]) => {
      calls.push([cmd, args]);
      return `${keys.privateKey}\n`;
    };
    const source = { keychain: { service: 'sealgate', account: 'deploy-bot' } };
    expect(lib.loadPrivateKey(source, { platform: 'darwin', runner })).toBe(keys.privateKey);
    expect(lib.loadPrivateKey(source, { platform: 'linux', runner })).toBe(keys.privateKey);
    expect(calls).toEqual([
      ['security', ['find-generic-password', '-s', 'sealgate', '-a', 'deploy-bot', '-w']],
      ['secret-tool', ['lookup', 'service', 'sealgate', 'account', 'deploy-bot']],
    ]);
    expect(() => lib.loadPrivateKey(source, { platform: 'win32', runner })).toThrow(
      /No supported key store/
    );
    expect(() =>
      lib.loadPrivateKey({ keychain: { service: '', account: 'x' } }, { platform: 'linux', runner })
    ).toThrow(/service and an account/);
    expect(() =>
      lib.loadPrivateKey(source, { platform: 'linux', runner: () => 'not a key' })
    ).toThrow();
  });

  it('reads a locked-down file and refuses one other users can read', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-key-'));
    const file = path.join(dir, 'agent.key');
    fs.writeFileSync(file, keys.privateKey, { mode: 0o600 });
    expect(lib.loadPrivateKey({ file }, { platform: 'linux' })).toBe(keys.privateKey);
    fs.chmodSync(file, 0o644);
    expect(() => lib.loadPrivateKey({ file }, { platform: 'linux' })).toThrow(/chmod 600/);
    expect(lib.loadPrivateKey({ file }, { platform: 'win32' })).toBe(keys.privateKey);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('reads an environment variable and needs a source', () => {
    process.env.SG_TEST_AGENT_KEY = keys.privateKey;
    expect(lib.loadPrivateKey({ env: 'SG_TEST_AGENT_KEY' })).toBe(keys.privateKey);
    delete process.env.SG_TEST_AGENT_KEY;
    expect(() => lib.loadPrivateKey({ env: 'SG_TEST_AGENT_KEY' })).toThrow(/not set/);
    expect(() => lib.loadPrivateKey({})).toThrow(/keychain, file or env/);
  });

  it('signs a rotation with the new key', () => {
    const next = lib.generateAgentKeys();
    const msg = lib.rotationMessage(AGENT_ID, next.publicKey, 'abc');
    expect(msg).toBe(['sealgate-agent-rotate-v1', AGENT_ID, next.publicKey, 'abc'].join('\n'));
    const sig = lib.signRotation(AGENT_ID, next.publicKey, 'abc', next.privateKey);
    expect(typeof sig).toBe('string');
    expect(sig).not.toBe(lib.signRotation(AGENT_ID, next.publicKey, 'abc', keys.privateKey));
  });
});

describe('agent library: key lists and the revocation list', () => {
  const GET = { method: 'GET', url: 'https://api.example/v1/items' };
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  function withKeys(status: string, extra: Record<string, unknown> = {}) {
    const { record, keys, sign } = setup();
    const other = lib.generateAgentKeys();
    const key = {
      keyid: record.keyid,
      publicKey: keys.publicKey,
      status,
      createdAt: 'x',
      retiresAt: null,
      revokedAt: null,
      ...extra,
    };
    const current = {
      keyid: lib.jwkThumbprint(other.publicKey),
      publicKey: other.publicKey,
      status: 'current',
    };
    return { record: { ...record, publicKey: other.publicKey, keys: [current, key] }, sign };
  }

  it('accepts a retiring key and refuses a retired, expired or revoked one', async () => {
    let t = withKeys('retiring', { retiresAt: new Date(NOW + 60_000).toISOString() });
    expect(
      (await lib.verifyAgentRequest(t.sign(GET), { agents: [t.record], now: NOW })).valid
    ).toBe(true);

    t = withKeys('retiring', { retiresAt: new Date(NOW - 1).toISOString() });
    expect(
      await lib.verifyAgentRequest(t.sign(GET), { agents: [t.record], now: NOW })
    ).toMatchObject({
      valid: false,
      error: 'Agent key was rotated out',
    });
    t = withKeys('retired');
    expect(
      (await lib.verifyAgentRequest(t.sign(GET), { agents: [t.record], now: NOW })).error
    ).toBe('Agent key was rotated out');
    t = withKeys('revoked', { revokedAt: 'x' });
    expect(
      (await lib.verifyAgentRequest(t.sign(GET), { agents: [t.record], now: NOW })).error
    ).toBe('Agent key is revoked');
  });

  it('keeps the last good revocation list when a refresh fails', async () => {
    const { record, sign } = setup();
    const url = 'https://mint.example/api/agents/revoked-cache-test';
    let fail = false;
    global.fetch = jest.fn(async () => {
      if (fail) throw new Error('down');
      return {
        status: 200,
        json: async () => ({ success: true, data: { generatedAt: 'x', agents: [], keys: [] } }),
      } as Response;
    }) as unknown as typeof fetch;
    const opts = { agents: [record], now: NOW, revocationUrl: url, revocationTtlSeconds: 0 };
    expect((await lib.verifyAgentRequest(sign(GET), opts)).valid).toBe(true);
    fail = true;
    expect(
      (
        await lib.verifyAgentRequest(sign(GET), {
          ...opts,
          nonceStore: lib.createMemoryNonceStore(),
        })
      ).valid
    ).toBe(true);

    // A list in the wrong shape counts as a failed load
    global.fetch = jest.fn(
      async () => ({ status: 200, json: async () => ({ data: {} }) }) as Response
    ) as unknown as typeof fetch;
    const bad = await lib.verifyAgentRequest(sign(GET), { ...opts, revocationUrl: `${url}-2` });
    expect(bad.error).toMatch(/revocation list/);
  });

  it('reports a rotated-out key from the list as retired', async () => {
    const { record, sign } = setup();
    global.fetch = jest.fn(
      async () =>
        ({
          status: 200,
          json: async () => ({
            data: {
              generatedAt: 'x',
              agents: [],
              keys: [{ keyid: record.keyid, agentId: AGENT_ID, reason: 'retired', at: 'x' }],
            },
          }),
        }) as Response
    ) as unknown as typeof fetch;
    const res = await lib.verifyAgentRequest(sign(GET), {
      agents: [record],
      now: NOW,
      revocationUrl: 'https://mint.example/r3',
    });
    expect(res.error).toBe('Agent key was rotated out');
  });
});

describe('agent library: expected host', () => {
  it('refuses a request signed for another host', async () => {
    const { record, sign } = setup();
    const opts = { agents: [record], now: NOW, nonceStore: lib.createMemoryNonceStore() };
    const req = sign({ method: 'GET', url: 'https://other.example/x' });
    const bad = await lib.verifyAgentRequest(req, { ...opts, expectedAuthority: 'shop.example' });
    expect(bad.error).toBe('Request was signed for a different host');
    const ok = await lib.verifyAgentRequest(req, { ...opts, expectedAuthority: 'other.example' });
    expect(ok.valid).toBe(true);
  });

  it('will not ask the server to verify without one', async () => {
    const res = await lib.verifyWithServer(
      { method: 'GET', url: 'https://x', headers: {} },
      { apiUrl: API }
    );
    expect(res).toEqual({ valid: false, error: 'expectedAuthority is required' });
  });
});
