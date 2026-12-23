import fs from 'fs';
import net from 'net';
import path from 'path';
import { promises as dnsPromises } from 'dns';

/**
 * Bot gate: block every bot that cannot prove who it is.
 *
 * A request passes when it:
 *   1. carries a valid Agent Sealgate agent signature (checked by the caller), or
 *   2. names a known bot in its User-Agent AND comes from that bot's published
 *      IP ranges, or from a host whose reverse DNS ends in the bot's domain
 *      and resolves back to the same IP, or
 *   3. does not look like a bot at all (a browser User-Agent).
 *
 * A User-Agent that names a known bot from any other IP is spoofed and is
 * blocked. A User-Agent that looks automated (curl, python-requests, "bot",
 * "crawler", empty, ...) but names no known bot is blocked as unverified.
 *
 * Limits: a scraper that sends a normal browser User-Agent is not caught here;
 * that needs behavioural detection, which this gate does not do.
 */

export type BotGateMode = 'strict' | 'monitor' | 'off';

export interface KnownBot {
  name: string;
  userAgent: string;
  ranges?: string;
  rangesUrl?: string;
  rdns?: string[];
}

export interface LoadedBot {
  name: string;
  pattern: RegExp;
  blocklist: net.BlockList | null;
  rangeCount: number;
  rdns: string[];
  /** File name in config/bots/ranges, if the bot has published ranges */
  rangesFile?: string;
  /** The vendor's own list, downloaded by the auto-refresh */
  rangesUrl?: string;
}

export interface BotDecision {
  allow: boolean;
  /** Why: verified, human, spoofed, unverified, allowlisted */
  reason:
    | 'agent-signature'
    | 'ip-range'
    | 'reverse-dns'
    | 'allowlisted'
    | 'human'
    | 'spoofed'
    | 'unverified';
  bot?: string;
  message: string;
}

/**
 * Plug-in point for extra detection (for example a separate behavioural
 * add-on). A detector sees every request the built-in checks let through and
 * may veto it. Detectors can only block, never let through a request the
 * built-in checks refused, so a faulty plug-in cannot weaken the gate.
 */
export interface BotDetectorContext {
  method: string;
  path: string;
  ip: string;
  userAgent: string;
  headers: Record<string, string | string[] | undefined>;
  /** Set when the request carried a valid agent signature */
  agent?: { id: string; name: string; owner: string };
  /** What the built-in checks decided */
  decision: BotDecision | { allow: true; reason: 'agent-signature'; message: string };
}

export interface DetectorVerdict {
  /** 'block' refuses the request; 'pass' leaves the decision as it is */
  verdict: 'block' | 'pass';
  /** Shown in the 403 body and the log when the detector blocks */
  reason?: string;
  /** Optional score for logging, 0 (human) to 1 (bot) */
  score?: number;
}

export interface BotDetector {
  name: string;
  inspect(ctx: BotDetectorContext): Promise<DetectorVerdict> | DetectorVerdict;
}

/**
 * Load detectors from modules named in BOT_GATE_PLUGINS (comma separated
 * package names or paths). Each module exports a detector, an array of
 * detectors, or createDetectors()/createDetector() returning them.
 */
export function loadDetectorPlugins(spec = process.env.BOT_GATE_PLUGINS ?? ''): BotDetector[] {
  const out: BotDetector[] = [];
  for (const name of spec
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)) {
    const target = name.startsWith('.') ? path.resolve(process.cwd(), name) : name;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const mod = require(target);
    const m = mod && mod.default ? mod.default : mod;
    const made =
      typeof m.createDetectors === 'function'
        ? m.createDetectors()
        : typeof m.createDetector === 'function'
          ? m.createDetector()
          : m;
    for (const d of Array.isArray(made) ? made : [made]) {
      if (!d || typeof d.name !== 'string' || typeof d.inspect !== 'function') {
        throw new Error(`BOT_GATE_PLUGINS: ${name} does not export a detector`);
      }
      out.push(d);
    }
  }
  return out;
}

export interface DnsResolver {
  reverse(ip: string): Promise<string[]>;
  lookup(hostname: string): Promise<string[]>;
}

export const systemResolver: DnsResolver = {
  reverse: (ip) => dnsPromises.reverse(ip),
  lookup: async (hostname) =>
    (await dnsPromises.lookup(hostname, { all: true })).map((a) => a.address),
};

/** User-Agents that look automated. Known bots are matched first. */
export const AUTOMATED_UA =
  /bot\b|bot\/|crawl|spider|slurp|scrap|curl\/|wget|python|httpx|aiohttp|go-http-client|java\/|okhttp|axios|node-fetch|undici|libwww|perl|ruby|php\/|guzzle|headless|phantomjs|selenium|playwright|puppeteer|httpclient|postman|insomnia|http_request|feedfetcher|^node$|^-?$/i;

export const DEFAULT_CONFIG_DIR = path.resolve(__dirname, '../../config/bots');

const IP_OR_CIDR = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*)(?:\/\d{1,3})?$/i;

/** Strip the IPv4-mapped IPv6 prefix so 1.2.3.4 matches IPv4 ranges. */
export function normalizeIp(ip: string | undefined): string {
  if (!ip) return '';
  const v = ip.trim();
  return v.toLowerCase().startsWith('::ffff:') && net.isIPv4(v.slice(7)) ? v.slice(7) : v;
}

/** Collect every IP or CIDR string anywhere in a parsed JSON value. */
export function collectCidrs(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    if (IP_OR_CIDR.test(value.trim())) out.push(value.trim());
  } else if (Array.isArray(value)) {
    for (const v of value) collectCidrs(v, out);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value)) collectCidrs(v, out);
  }
  return out;
}

/** Build a BlockList from CIDRs; returns the list and how many entries loaded. */
export function buildBlockList(cidrs: string[]): { list: net.BlockList; count: number } {
  const list = new net.BlockList();
  let count = 0;
  for (const c of cidrs) {
    const [addr, bits] = c.split('/');
    const type = net.isIPv4(addr) ? 'ipv4' : net.isIPv6(addr) ? 'ipv6' : null;
    if (!type) continue;
    const max = type === 'ipv4' ? 32 : 128;
    const prefix = bits === undefined ? max : Number(bits);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) continue;
    list.addSubnet(addr, prefix, type);
    count++;
  }
  return { list, count };
}

function ipMatches(list: net.BlockList | null, ip: string): boolean {
  if (!list) return false;
  if (net.isIPv4(ip)) return list.check(ip, 'ipv4');
  if (net.isIPv6(ip)) return list.check(ip, 'ipv6');
  return false;
}

export interface BotGateOptions {
  mode?: BotGateMode;
  configDir?: string;
  /** Use these instead of reading known-bots.json */
  bots?: KnownBot[];
  /** Ranges by file name, instead of reading the ranges folder */
  ranges?: Record<string, unknown>;
  /** IPs or CIDRs that always pass (your own monitors, for example) */
  allowIps?: string[];
  resolver?: DnsResolver;
  /** Cache reverse-DNS answers this long. Default 1 hour. */
  dnsCacheSeconds?: number;
  /** Give up on reverse DNS after this long. Default 2 seconds. */
  dnsTimeoutMs?: number;
}

export function modeFromEnv(): BotGateMode {
  const v = (process.env.BOT_GATE_MODE ?? 'strict').trim().toLowerCase();
  return v === 'off' || v === 'monitor' ? v : 'strict';
}

export class BotGate {
  readonly bots: LoadedBot[];
  private allow: net.BlockList | null;
  private resolver: DnsResolver;
  private dnsCache = new Map<string, { ok: boolean; until: number }>();
  private dnsCacheMs: number;
  private dnsTimeoutMs: number;

  constructor(options: BotGateOptions = {}) {
    const dir = options.configDir ?? process.env.BOT_GATE_CONFIG_DIR ?? DEFAULT_CONFIG_DIR;
    const bots = options.bots ?? BotGate.readBots(dir);
    this.bots = bots.map((b) => {
      let cidrs: string[] = [];
      if (b.ranges) {
        const data = options.ranges ? options.ranges[b.ranges] : BotGate.readRanges(dir, b.ranges);
        cidrs = data === undefined ? [] : collectCidrs(data);
      }
      const { list, count } = buildBlockList(cidrs);
      return {
        name: b.name,
        // Patterns come from the operator's own known-bots.json, never from a request.
        pattern: new RegExp(b.userAgent, 'i'), // nosemgrep: unsafe-regex
        blocklist: count > 0 ? list : null,
        rangeCount: count,
        rdns: (b.rdns ?? []).map((d) => d.toLowerCase().replace(/^\.+/, '')),
        rangesFile: b.ranges ? path.basename(b.ranges) : undefined,
        rangesUrl: b.rangesUrl,
      };
    });
    const allowIps =
      options.allowIps ??
      (process.env.BOT_GATE_ALLOW_IPS ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const allow = buildBlockList(allowIps);
    this.allow = allow.count > 0 ? allow.list : null;
    this.resolver = options.resolver ?? systemResolver;
    this.dnsCacheMs = (options.dnsCacheSeconds ?? 3600) * 1000;
    this.dnsTimeoutMs = options.dnsTimeoutMs ?? 2000;
  }

  static readBots(dir: string): KnownBot[] {
    const file = path.join(dir, 'known-bots.json');
    try {
      const json = JSON.parse(fs.readFileSync(file, 'utf8'));
      return Array.isArray(json.bots) ? json.bots : [];
    } catch (err) {
      console.warn(
        `[BotGate] Could not read ${file}; no bots can be verified by name:`,
        (err as Error).message
      );
      return [];
    }
  }

  static readRanges(dir: string, file: string): unknown {
    const safe = path.basename(file);
    try {
      return JSON.parse(fs.readFileSync(path.join(dir, 'ranges', safe), 'utf8'));
    } catch {
      return undefined;
    }
  }

  /**
   * Swap in a fresh copy of one ranges file (for every bot that uses it).
   * A list with no IP ranges in it is ignored, so a bad download never
   * empties a bot's ranges. Returns how many ranges were loaded, or 0.
   */
  updateRanges(file: string, data: unknown): number {
    const safe = path.basename(file);
    const { list, count } = buildBlockList(collectCidrs(data));
    if (count === 0) return 0;
    let used = false;
    for (const bot of this.bots) {
      if (bot.rangesFile !== safe) continue;
      bot.blocklist = list;
      bot.rangeCount = count;
      used = true;
    }
    return used ? count : 0;
  }

  /** Which known bot a User-Agent names, if any. */
  matchBot(userAgent: string): LoadedBot | undefined {
    return this.bots.find((b) => b.pattern.test(userAgent));
  }

  /** Reverse DNS, then forward DNS back to the same IP. */
  async reverseDnsMatches(ip: string, domains: string[]): Promise<boolean> {
    if (domains.length === 0 || !net.isIP(ip)) return false;
    const key = `${ip}|${domains.join(',')}`;
    const cached = this.dnsCache.get(key);
    if (cached && cached.until > Date.now()) return cached.ok;

    const check = async (): Promise<boolean> => {
      const names = await this.resolver.reverse(ip);
      for (const raw of names) {
        const name = raw.toLowerCase().replace(/\.$/, '');
        if (!domains.some((d) => name === d || name.endsWith(`.${d}`))) continue;
        const addrs = await this.resolver.lookup(name);
        if (addrs.map(normalizeIp).includes(ip)) return true;
      }
      return false;
    };
    let ok = false;
    try {
      ok = await Promise.race([
        check(),
        new Promise<boolean>((resolve) =>
          setTimeout(() => resolve(false), this.dnsTimeoutMs).unref()
        ),
      ]);
    } catch {
      ok = false;
    }
    if (this.dnsCache.size > 10_000) this.dnsCache.clear();
    this.dnsCache.set(key, { ok, until: Date.now() + this.dnsCacheMs });
    return ok;
  }

  /**
   * Decide on a request that carries no valid agent signature.
   * @param userAgent the User-Agent header ('' if missing)
   * @param rawIp the client IP as the server sees it
   */
  async decide(userAgent: string, rawIp: string | undefined): Promise<BotDecision> {
    const ip = normalizeIp(rawIp);
    const ua = userAgent.trim();
    if (ipMatches(this.allow, ip)) {
      return { allow: true, reason: 'allowlisted', message: 'IP is on the allow list' };
    }
    const bot = this.matchBot(ua);
    if (bot) {
      if (ipMatches(bot.blocklist, ip)) {
        return {
          allow: true,
          reason: 'ip-range',
          bot: bot.name,
          message: `${bot.name} from a published IP range`,
        };
      }
      if (await this.reverseDnsMatches(ip, bot.rdns)) {
        return {
          allow: true,
          reason: 'reverse-dns',
          bot: bot.name,
          message: `${bot.name} confirmed by reverse DNS`,
        };
      }
      return {
        allow: false,
        reason: 'spoofed',
        bot: bot.name,
        message: `User-Agent claims ${bot.name} but the IP is not one of ${bot.name}'s`,
      };
    }
    if (AUTOMATED_UA.test(ua)) {
      return {
        allow: false,
        reason: 'unverified',
        message:
          'Automated clients must identify with a signed agent identity or a verifiable bot name and IP',
      };
    }
    return { allow: true, reason: 'human', message: 'Browser User-Agent' };
  }
}
