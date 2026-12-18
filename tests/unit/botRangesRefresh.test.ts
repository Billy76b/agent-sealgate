/**
 * Auto-refresh of the bot gate's published IP lists, and the bundled lists.
 */
import fs from 'fs';
import path from 'path';
import { BotGate, collectCidrs, DEFAULT_CONFIG_DIR } from '../../src/services/botGate.service';
import {
  autoRefreshFromEnv,
  FetchLike,
  refreshRanges,
  startAutoRefresh,
} from '../../src/services/botRangesRefresh';
import { getBotGate, resetBotGate } from '../../src/middleware/botGate';

const GPTBOT = 'Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)';
const SEARCH = 'Mozilla/5.0 (compatible; OAI-SearchBot/1.0)';
const OLD_IP = '20.15.240.70';
const NEW_IP = '52.230.152.5';

function gate(): BotGate {
  return new BotGate({
    allowIps: [],
    bots: [
      { name: 'GPTBot', userAgent: 'GPTBot', ranges: 'gptbot.json', rangesUrl: 'https://example.com/gptbot.json' },
      { name: 'GPTBot2', userAgent: 'GPTBotTwo', ranges: 'gptbot.json', rangesUrl: 'https://example.com/gptbot.json' },
      { name: 'OAI-SearchBot', userAgent: 'OAI-SearchBot', ranges: 'search.json', rangesUrl: 'http://example.com/s.json' },
      { name: 'NoUrl', userAgent: 'NoUrlBot', ranges: 'nourl.json' },
    ],
    ranges: {
      'gptbot.json': { prefixes: [{ ipv4Prefix: '20.15.240.64/28' }] },
      'search.json': ['10.0.0.0/8'],
    },
  });
}

function fakeFetch(answers: Record<string, { status?: number; body?: string; throws?: Error }>): FetchLike & {
  urls: string[];
} {
  const f = (async (url: string) => {
    f.urls.push(url);
    const a = answers[url];
    if (!a) throw new Error('no route');
    if (a.throws) throw a.throws;
    const status = a.status ?? 200;
    return { ok: status < 400, status, text: async () => a.body ?? '' };
  }) as unknown as FetchLike & { urls: string[] };
  f.urls = [];
  return f;
}

const GOOD = JSON.stringify({ prefixes: [{ ipv4Prefix: '52.230.152.0/24' }, { ipv6Prefix: '2001:db8::/32' }] });

describe('refreshRanges', () => {
  it('loads a good download into every bot that shares the file, once per file', async () => {
    const g = gate();
    expect((await g.decide(GPTBOT, NEW_IP)).allow).toBe(false);
    const f = fakeFetch({ 'https://example.com/gptbot.json': { body: GOOD } });
    const results = await refreshRanges(g, { fetchImpl: f });

    expect(f.urls).toEqual(['https://example.com/gptbot.json']);
    expect(results).toEqual([
      { file: 'gptbot.json', url: 'https://example.com/gptbot.json', ok: true, count: 2 },
      { file: 'search.json', url: 'http://example.com/s.json', ok: false, error: 'only https URLs are fetched' },
    ]);
    expect((await g.decide(GPTBOT, NEW_IP)).allow).toBe(true);
    expect((await g.decide(GPTBOT, OLD_IP)).allow).toBe(false);
    expect((await g.decide('GPTBotTwo', NEW_IP)).allow).toBe(true);
    // The http list was never fetched, so its bundled copy stays
    expect((await g.decide(SEARCH, '10.1.2.3')).allow).toBe(true);
  });

  it.each([
    ['an HTTP error', { status: 503 }, 'HTTP 503'],
    ['a network error', { throws: new Error('ECONNRESET') }, 'ECONNRESET'],
    ['a timeout', { throws: Object.assign(new Error('aborted'), { name: 'AbortError' }) }, 'timed out'],
    ['bad JSON', { body: '<html>' }, expect.stringContaining('JSON')],
    ['a list with no IPs', { body: '{"prefixes":[]}' }, 'no IP ranges found in the answer'],
    ['an oversized answer', { body: JSON.stringify(['1.2.3.0/24', 'x'.repeat(100)]) }, 'answer is too large'],
  ])('keeps the old list after %s', async (_label, answer, error) => {
    const g = gate();
    const f = fakeFetch({ 'https://example.com/gptbot.json': answer });
    const [r] = await refreshRanges(g, { fetchImpl: f, maxBytes: 50 });
    expect(r).toEqual({ file: 'gptbot.json', url: 'https://example.com/gptbot.json', ok: false, error });
    expect((await g.decide(GPTBOT, OLD_IP)).allow).toBe(true);
  });

  it('aborts a download that takes too long', async () => {
    const g = gate();
    const slow: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () =>
          reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
        );
      });
    const [r] = await refreshRanges(g, { fetchImpl: slow, timeoutMs: 5 });
    expect(r.error).toBe('timed out');
  });

  it('ignores an update for a file no bot uses, or one with no ranges', () => {
    const g = gate();
    expect(g.updateRanges('other.json', ['1.2.3.0/24'])).toBe(0);
    expect(g.updateRanges('gptbot.json', { nothing: true })).toBe(0);
    expect(g.updateRanges('../gptbot.json', ['1.2.3.0/24'])).toBe(1);
  });
});

describe('autoRefreshFromEnv', () => {
  it('is on in production and off elsewhere unless set', () => {
    expect(autoRefreshFromEnv({ NODE_ENV: 'production' })).toBe(true);
    expect(autoRefreshFromEnv({ NODE_ENV: 'test' })).toBe(false);
    expect(autoRefreshFromEnv({})).toBe(false);
    expect(autoRefreshFromEnv({ NODE_ENV: 'test', BOT_GATE_AUTO_REFRESH: 'on' })).toBe(true);
    expect(autoRefreshFromEnv({ NODE_ENV: 'production', BOT_GATE_AUTO_REFRESH: 'false' })).toBe(false);
    expect(autoRefreshFromEnv({ NODE_ENV: 'production', BOT_GATE_AUTO_REFRESH: 'maybe' })).toBe(true);
  });
});

describe('startAutoRefresh', () => {
  afterEach(() => jest.useRealTimers());

  it('refreshes now and on every interval until stopped, and logs what failed', async () => {
    jest.useFakeTimers();
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const g = gate();
    const f = fakeFetch({ 'https://example.com/gptbot.json': { body: GOOD } });
    const stop = startAutoRefresh(g, { fetchImpl: f, intervalMs: 1000 });
    await jest.advanceTimersByTimeAsync(0);
    expect(f.urls).toHaveLength(1);
    expect(warn).toHaveBeenCalledWith('[BotGate] refreshed 1 of 2 published IP lists');
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('kept the old search.json'));
    await jest.advanceTimersByTimeAsync(1000);
    expect(f.urls).toHaveLength(2);
    stop();
    await jest.advanceTimersByTimeAsync(5000);
    expect(f.urls).toHaveLength(2);
    log.mockRestore();
    warn.mockRestore();
  });

  it('can run without logging', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const f = fakeFetch({});
    const stop = startAutoRefresh(gate(), { fetchImpl: f, log: false });
    await new Promise((r) => setImmediate(r));
    stop();
    expect(f.urls).toHaveLength(1);
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  it('starts with the shared gate when BOT_GATE_AUTO_REFRESH is on, and stops on reset', async () => {
    const before = process.env.BOT_GATE_AUTO_REFRESH;
    const realFetch = global.fetch;
    const calls: string[] = [];
    global.fetch = (async (url: string) => {
      calls.push(String(url));
      return { ok: false, status: 500, text: async () => '' };
    }) as unknown as typeof fetch;
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      process.env.BOT_GATE_AUTO_REFRESH = 'true';
      resetBotGate();
      const g = getBotGate();
      await new Promise((r) => setTimeout(r, 20));
      expect(calls.length).toBeGreaterThan(0);
      expect(calls.every((u) => u.startsWith('https://'))).toBe(true);
      // The bundled ClaudeBot list is still in place after the failed downloads
      expect(g.bots.find((b) => b.name === 'ClaudeBot')?.rangeCount).toBeGreaterThan(0);
      resetBotGate();
    } finally {
      global.fetch = realFetch;
      if (before === undefined) delete process.env.BOT_GATE_AUTO_REFRESH;
      else process.env.BOT_GATE_AUTO_REFRESH = before;
      log.mockRestore();
      warn.mockRestore();
    }
  });
});

describe('bundled bot list', () => {
  const config = JSON.parse(fs.readFileSync(path.join(DEFAULT_CONFIG_DIR, 'known-bots.json'), 'utf8'));

  it('gives every bot an https list on the vendor domain and a valid name pattern', () => {
    for (const bot of config.bots) {
      expect(() => new RegExp(bot.userAgent, 'i')).not.toThrow();
      if (!bot.rangesUrl) continue;
      expect(bot.rangesUrl).toMatch(
        /^https:\/\/(openai\.com|www\.bing\.com|search\.developer\.apple\.com|claude\.com|www\.perplexity\.ai|index\.commoncrawl\.org|mistral\.ai|duckduckgo\.com|developers\.google\.com|amzndevresources\.com)\//
      );
    }
  });

  it('loads every bundled snapshot with at least one range', () => {
    const dir = path.join(DEFAULT_CONFIG_DIR, 'ranges');
    const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
    expect(files.length).toBeGreaterThanOrEqual(10);
    const used = new Set(config.bots.map((b: { ranges?: string }) => b.ranges));
    for (const f of files) {
      expect(used.has(f)).toBe(true);
      expect(collectCidrs(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))).length).toBeGreaterThan(0);
    }
  });

  it('matches the newly added crawlers by name', () => {
    const g = new BotGate({ configDir: DEFAULT_CONFIG_DIR, allowIps: [] });
    expect(g.matchBot('Mozilla/5.0 (compatible; AdsBot-Google; +http://www.google.com/adsbot.html)')?.name).toBe(
      'Google special crawlers'
    );
    expect(g.matchBot('Mozilla/5.0 (compatible; Amazonbot/0.1)')?.name).toBe('Amazonbot');
    expect(g.matchBot('DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)')?.name).toBe('DuckDuckBot');
    expect(g.matchBot('Mozilla/5.0 (compatible; OAI-AdsBot/1.0)')?.name).toBe('OAI-AdsBot');
  });
});
