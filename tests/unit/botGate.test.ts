/**
 * Bot gate: known bots must come from their own IPs (published ranges or
 * reverse DNS), other automated clients must sign as an agent, browsers pass.
 */
import express from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import {
  AUTOMATED_UA,
  BotDetector,
  BotGate,
  buildBlockList,
  collectCidrs,
  DEFAULT_CONFIG_DIR,
  DnsResolver,
  loadDetectorPlugins,
  modeFromEnv,
  normalizeIp,
} from '../../src/services/botGate.service';
import { botGate, getBotGate, resetBotGate } from '../../src/middleware/botGate';
import { AgentService } from '../../src/services/agent.service';

const BROWSER = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36';
const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const GPTBOT = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)';

const BOTS = [
  { name: 'Googlebot', userAgent: 'Googlebot', ranges: 'googlebot.json', rdns: ['googlebot.com', '.google.com'] },
  { name: 'GPTBot', userAgent: 'GPTBot', ranges: 'gptbot.json' },
  { name: 'NoRanges', userAgent: 'NoRangesBot' },
];
const RANGES = {
  'googlebot.json': { prefixes: [{ ipv4Prefix: '66.249.64.0/27' }, { ipv6Prefix: '2001:4860:4801:10::/64' }] },
  'gptbot.json': { prefixes: [{ ipv4Prefix: '20.15.240.64/28' }, { note: 'not an ip' }] },
};

function resolver(map: Record<string, string[]>, forward: Record<string, string[]> = {}): DnsResolver & {
  calls: number;
} {
  const r = {
    calls: 0,
    async reverse(ip: string) {
      r.calls++;
      if (!(ip in map)) throw new Error('ENOTFOUND');
      return map[ip];
    },
    async lookup(host: string) {
      return forward[host] ?? [];
    },
  };
  return r;
}

describe('bot gate helpers', () => {
  it('normalises IPv4-mapped IPv6 addresses', () => {
    expect(normalizeIp('::ffff:66.249.64.1')).toBe('66.249.64.1');
    expect(normalizeIp(' 2001:db8::1 ')).toBe('2001:db8::1');
    expect(normalizeIp('::ffff:zz')).toBe('::ffff:zz');
    expect(normalizeIp(undefined)).toBe('');
  });

  it('collects IPs and CIDRs from any JSON shape', () => {
    expect(collectCidrs({ a: ['1.2.3.0/24', { b: '2001:db8::/32' }], c: 'hello', d: 5, e: null })).toEqual([
      '1.2.3.0/24',
      '2001:db8::/32',
    ]);
    expect(collectCidrs(' 9.9.9.9 ')).toEqual(['9.9.9.9']);
  });

  it('builds block lists and skips bad entries', () => {
    const { list, count } = buildBlockList(['1.2.3.0/24', '5.5.5.5', '2001:db8::/32', 'x/8', '1.2.3.4/40', '1.2.3.4/a']);
    expect(count).toBe(3);
    expect(list.check('1.2.3.9', 'ipv4')).toBe(true);
    expect(list.check('5.5.5.5', 'ipv4')).toBe(true);
    expect(list.check('2001:db8::5', 'ipv6')).toBe(true);
  });

  it('reads the mode from BOT_GATE_MODE, strict by default', () => {
    const saved = process.env.BOT_GATE_MODE;
    delete process.env.BOT_GATE_MODE;
    expect(modeFromEnv()).toBe('strict');
    process.env.BOT_GATE_MODE = ' Monitor ';
    expect(modeFromEnv()).toBe('monitor');
    process.env.BOT_GATE_MODE = 'off';
    expect(modeFromEnv()).toBe('off');
    process.env.BOT_GATE_MODE = 'whatever';
    expect(modeFromEnv()).toBe('strict');
    process.env.BOT_GATE_MODE = saved;
  });

  it('flags automated User-Agents and not browsers', () => {
    for (const ua of ['curl/8.4.0', 'python-requests/2.31', 'Go-http-client/1.1', 'axios/1.6', '', 'SomeBot/1.0', 'HeadlessChrome']) {
      expect(AUTOMATED_UA.test(ua)).toBe(true);
    }
    expect(AUTOMATED_UA.test(BROWSER)).toBe(false);
  });
});

describe('BotGate.decide', () => {
  const gate = (extra: Partial<ConstructorParameters<typeof BotGate>[0]> = {}) =>
    new BotGate({ bots: BOTS, ranges: RANGES, allowIps: [], resolver: resolver({}), ...extra });

  it('passes a known bot from its published ranges, IPv4, mapped and IPv6', async () => {
    const g = gate();
    expect(await g.decide(GOOGLEBOT, '66.249.64.5')).toMatchObject({ allow: true, reason: 'ip-range', bot: 'Googlebot' });
    expect(await g.decide(GOOGLEBOT, '::ffff:66.249.64.5')).toMatchObject({ allow: true, reason: 'ip-range' });
    expect(await g.decide(GOOGLEBOT, '2001:4860:4801:10::1')).toMatchObject({ allow: true, reason: 'ip-range' });
    expect(await g.decide(GPTBOT, '20.15.240.70')).toMatchObject({ allow: true, bot: 'GPTBot' });
  });

  it('rejects a known bot name from any other IP as spoofed', async () => {
    const g = gate();
    expect(await g.decide(GOOGLEBOT, '203.0.113.9')).toMatchObject({ allow: false, reason: 'spoofed', bot: 'Googlebot' });
    expect(await g.decide(GPTBOT, '66.249.64.5')).toMatchObject({ allow: false, reason: 'spoofed' });
    expect(await g.decide('NoRangesBot/1', '1.1.1.1')).toMatchObject({ allow: false, reason: 'spoofed' });
    expect(await g.decide(GOOGLEBOT, 'not-an-ip')).toMatchObject({ allow: false, reason: 'spoofed' });
  });

  it('confirms a bot by reverse then forward DNS, and caches the answer', async () => {
    const r = resolver(
      { '198.51.100.7': ['crawl-198-51-100-7.googlebot.com.'], '198.51.100.8': ['evil.googlebot.com.example'] },
      { 'crawl-198-51-100-7.googlebot.com': ['198.51.100.7'] }
    );
    const g = gate({ resolver: r });
    expect(await g.decide(GOOGLEBOT, '198.51.100.7')).toMatchObject({ allow: true, reason: 'reverse-dns' });
    expect(await g.decide(GOOGLEBOT, '198.51.100.7')).toMatchObject({ allow: true, reason: 'reverse-dns' });
    expect(r.calls).toBe(1);
    expect(await g.decide(GOOGLEBOT, '198.51.100.8')).toMatchObject({ allow: false, reason: 'spoofed' });
    expect(await g.decide(GOOGLEBOT, '198.51.100.99')).toMatchObject({ allow: false, reason: 'spoofed' });
  });

  it('refuses reverse DNS whose forward lookup points elsewhere', async () => {
    const r = resolver(
      { '198.51.100.9': ['crawl.googlebot.com'] },
      { 'crawl.googlebot.com': ['198.51.100.10'] }
    );
    expect(await gate({ resolver: r }).decide(GOOGLEBOT, '198.51.100.9')).toMatchObject({ reason: 'spoofed' });
  });

  it('gives up on slow DNS', async () => {
    const slow: DnsResolver = {
      reverse: () => new Promise((resolve) => setTimeout(() => resolve(['x.googlebot.com']), 200)),
      lookup: async () => ['198.51.100.11'],
    };
    const g = gate({ resolver: slow, dnsTimeoutMs: 10 });
    expect(await g.decide(GOOGLEBOT, '198.51.100.11')).toMatchObject({ reason: 'spoofed' });
  });

  it('clears the DNS cache when it gets large and re-checks after it expires', async () => {
    const r = resolver({});
    const g = gate({ resolver: r, dnsCacheSeconds: 0 });
    await g.reverseDnsMatches('198.51.100.1', ['googlebot.com']);
    await g.reverseDnsMatches('198.51.100.1', ['googlebot.com']);
    expect(r.calls).toBe(2);
    const cache = (g as unknown as { dnsCache: Map<string, unknown> }).dnsCache;
    for (let i = 0; i <= 10_001; i++) cache.set(`k${i}`, { ok: false, until: 0 });
    await g.reverseDnsMatches('198.51.100.2', ['googlebot.com']);
    expect(cache.size).toBe(1);
    expect(await g.reverseDnsMatches('198.51.100.3', [])).toBe(false);
  });

  it('blocks unverified automated clients and passes browsers', async () => {
    const g = gate();
    expect(await g.decide('curl/8.4.0', '1.2.3.4')).toMatchObject({ allow: false, reason: 'unverified' });
    expect(await g.decide('', '1.2.3.4')).toMatchObject({ allow: false, reason: 'unverified' });
    expect(await g.decide(BROWSER, '1.2.3.4')).toMatchObject({ allow: true, reason: 'human' });
  });

  it('always passes allow-listed IPs, from options or BOT_GATE_ALLOW_IPS', async () => {
    expect(await gate({ allowIps: ['10.0.0.0/8'] }).decide('curl/8', '10.1.2.3')).toMatchObject({
      allow: true,
      reason: 'allowlisted',
    });
    process.env.BOT_GATE_ALLOW_IPS = ' 192.0.2.1 , ';
    const g = new BotGate({ bots: BOTS, ranges: RANGES, resolver: resolver({}) });
    delete process.env.BOT_GATE_ALLOW_IPS;
    expect(await g.decide('curl/8', '192.0.2.1')).toMatchObject({ reason: 'allowlisted' });
  });
});

describe('BotGate config files', () => {
  let dir: string;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'botgate-'));
    fs.mkdirSync(path.join(dir, 'ranges'));
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  it('reads known-bots.json and the ranges folder', async () => {
    fs.writeFileSync(path.join(dir, 'known-bots.json'), JSON.stringify({ bots: BOTS }));
    fs.writeFileSync(path.join(dir, 'ranges', 'gptbot.json'), JSON.stringify(RANGES['gptbot.json']));
    const g = new BotGate({ configDir: dir, allowIps: [], resolver: resolver({}) });
    expect(g.bots.map((b) => b.rangeCount)).toEqual([0, 1, 0]);
    expect(await g.decide(GPTBOT, '20.15.240.65')).toMatchObject({ allow: true });
  });

  it('uses BOT_GATE_CONFIG_DIR, and works with no bots when the file is missing or odd', () => {
    process.env.BOT_GATE_CONFIG_DIR = dir;
    expect(new BotGate({ allowIps: [] }).bots).toEqual([]);
    delete process.env.BOT_GATE_CONFIG_DIR;
    fs.writeFileSync(path.join(dir, 'known-bots.json'), JSON.stringify({ bots: 'nope' }));
    expect(new BotGate({ configDir: dir, allowIps: [] }).bots).toEqual([]);
  });

  it('does not read range files outside the ranges folder', () => {
    fs.writeFileSync(path.join(dir, 'secret.json'), JSON.stringify(['1.2.3.4']));
    expect(BotGate.readRanges(dir, '../secret.json')).toBeUndefined();
  });

  it('ships a known-bots list that loads', () => {
    const g = new BotGate({ configDir: DEFAULT_CONFIG_DIR, allowIps: [] });
    expect(g.bots.map((b) => b.name)).toEqual(expect.arrayContaining(['Googlebot', 'GPTBot', 'ClaudeBot']));
    expect(g.matchBot('Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)')?.name).toBe('ClaudeBot');
  });
});

describe('loadDetectorPlugins', () => {
  let dir: string;
  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'botplug-'));
    fs.writeFileSync(path.join(dir, 'one.js'), "module.exports = { name: 'one', inspect: () => ({ verdict: 'pass' }) };");
    fs.writeFileSync(
      path.join(dir, 'many.js'),
      "exports.createDetectors = () => [{ name: 'a', inspect: () => null }, { name: 'b', inspect: () => null }];"
    );
    fs.writeFileSync(path.join(dir, 'factory.js'), "exports.default = { createDetector: () => ({ name: 'f', inspect: () => null }) };");
    fs.writeFileSync(path.join(dir, 'bad.js'), 'module.exports = { nope: true };');
  });
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

  it('loads detectors from paths, factories and default exports', () => {
    const rel = './' + path.relative(process.cwd(), path.join(dir, 'many.js'));
    const names = loadDetectorPlugins(`${path.join(dir, 'one.js')}, ${rel},${path.join(dir, 'factory.js')}`).map((d) => d.name);
    expect(names).toEqual(['one', 'a', 'b', 'f']);
    expect(loadDetectorPlugins('')).toEqual([]);
    expect(loadDetectorPlugins()).toEqual([]);
  });

  it('refuses a module that is not a detector', () => {
    expect(() => loadDetectorPlugins(path.join(dir, 'bad.js'))).toThrow('does not export a detector');
  });
});

describe('botGate middleware', () => {
  const gate = new BotGate({ bots: BOTS, ranges: RANGES, allowIps: [], resolver: resolver({}) });

  function appWith(options: Parameters<typeof botGate>[0], verify?: AgentService['verifyRequest']) {
    const app = express();
    app.set('trust proxy', true);
    const agents = { verifyRequest: verify ?? (async () => ({ valid: false, error: 'Unknown agent key' })) } as unknown as AgentService;
    app.use(botGate({ gate, agents, detectors: [], ...options }));
    app.get('/x', (req, res) => res.json({ agent: (req as { agent?: { id: string } }).agent?.id ?? null }));
    app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      void _next;
      res.status(500).json({ error: err.message });
    });
    return app;
  }

  it('blocks curl and a spoofed Googlebot in strict mode, passes a browser and a real bot', async () => {
    const app = appWith({ mode: 'strict' });
    const blocked = await request(app).get('/x').set('User-Agent', 'curl/8.4.0').expect(403);
    expect(blocked.body.error.code).toBe('BOT_NOT_VERIFIED');
    await request(app).get('/x').set('User-Agent', GOOGLEBOT).set('X-Forwarded-For', '203.0.113.1').expect(403);
    await request(app).get('/x').set('User-Agent', GOOGLEBOT).set('X-Forwarded-For', '66.249.64.2').expect(200);
    await request(app).get('/x').set('User-Agent', BROWSER).expect(200);
  });

  it('only logs in monitor mode and does nothing when off', async () => {
    await request(appWith({ mode: 'monitor' })).get('/x').set('User-Agent', 'curl/8').expect(200);
    await request(appWith({ mode: 'off' })).get('/x').set('User-Agent', 'curl/8').expect(200);
  });

  it('reads the mode from the environment when none is given', async () => {
    const saved = process.env.BOT_GATE_MODE;
    process.env.BOT_GATE_MODE = 'strict';
    await request(appWith({})).get('/x').set('User-Agent', 'curl/8').expect(403);
    process.env.BOT_GATE_MODE = saved;
  });

  it('skips requests the skip function picks', async () => {
    const app = appWith({ mode: 'strict', skip: async (req) => req.path === '/x' });
    await request(app).get('/x').set('User-Agent', 'curl/8').expect(200);
  });

  it('passes a valid agent signature and sets req.agent', async () => {
    const app = appWith({ mode: 'strict' }, async () => ({ valid: true, agent: { id: 'agt_1' } as never }));
    const res = await request(app).get('/x').set('User-Agent', 'curl/8').set('Signature-Input', 'sig1=()').expect(200);
    expect(res.body.agent).toBe('agt_1');
  });

  it('blocks a bad agent signature, but lets an unknown key fall through to the name and IP check', async () => {
    const bad = appWith({ mode: 'strict' }, async () => ({ valid: false, error: 'Agent is revoked' }));
    const res = await request(bad).get('/x').set('User-Agent', BROWSER).set('Signature-Input', 'sig1=()').expect(403);
    expect(res.body.error.message).toMatch(/Agent is revoked/);
    const unknown = appWith({ mode: 'strict' });
    await request(unknown).get('/x').set('User-Agent', BROWSER).set('Signature-Input', 'sig1=()').expect(200);
    await request(unknown).get('/x').set('User-Agent', 'curl/8').set('Signature-Input', 'sig1=()').expect(403);
  });

  it('lets detectors veto a request the built-in checks passed, never approve one', async () => {
    const seen: string[] = [];
    const veto: BotDetector = {
      name: 'rate',
      inspect: (ctx) => {
        seen.push(`${ctx.decision.reason}:${ctx.agent?.id ?? '-'}`);
        return ctx.userAgent.includes('Chrome') ? { verdict: 'block', reason: 'too fast' } : { verdict: 'pass' };
      },
    };
    const noReason: BotDetector = { name: 'quiet', inspect: async () => ({ verdict: 'block' }) };
    const approve: BotDetector = { name: 'yes', inspect: () => ({ verdict: 'pass' }) };

    const res = await request(appWith({ mode: 'strict', detectors: [approve, veto] })).get('/x').set('User-Agent', BROWSER).expect(403);
    expect(res.body.error.message).toBe('rate: too fast');
    await request(appWith({ mode: 'strict', detectors: [noReason] })).get('/x').set('User-Agent', BROWSER).expect(403);
    await request(appWith({ mode: 'strict', detectors: [approve] })).get('/x').set('User-Agent', 'curl/8').expect(403);
    const signed = appWith({ mode: 'strict', detectors: [veto] }, async () => ({ valid: true, agent: { id: 'agt_2', name: 'n', owner: 'o' } as never }));
    await request(signed).get('/x').set('User-Agent', 'agent/1').set('Signature-Input', 'sig1=()').expect(200);
    expect(seen).toEqual(['human:-', 'agent-signature:agt_2']);
  });

  it('passes errors to the error handler', async () => {
    const app = appWith({ mode: 'strict' }, async () => {
      throw new Error('db down');
    });
    const res = await request(app).get('/x').set('Signature-Input', 'sig1=()').expect(500);
    expect(res.body.error).toBe('db down');
  });

  it('builds the shared gate and plug-ins once until reset', async () => {
    resetBotGate();
    const a = getBotGate();
    expect(getBotGate()).toBe(a);
    resetBotGate();
    expect(getBotGate()).not.toBe(a);
    const app = express();
    app.use(botGate({ mode: 'strict', agents: {} as AgentService }));
    app.get('/x', (_req, res) => res.send('ok'));
    await request(app).get('/x').set('User-Agent', BROWSER).expect(200);
    await request(app).get('/x').set('User-Agent', 'curl/8').expect(403);
    resetBotGate();
  });
});
