import { NextFunction, Request, Response } from 'express';
import net from 'net';

/**
 * Settings that are easy to get wrong and quietly weaken the protections:
 *
 * - TRUST_PROXY=true trusts every X-Forwarded-For hop, so any client can
 *   pick its own address and get past the bot gate's IP check and the
 *   per-address rate limits. Name your proxy's address or subnet instead.
 * - Replay protection (agent nonces) and rate limits are kept per process
 *   unless REDIS_URL is set. With more than one server process, a replayed
 *   request sent to another process is accepted.
 */
export interface DeploymentCheck {
  errors: string[];
  warnings: string[];
}

export function parseTrustProxy(value: string | undefined): boolean | number | string | undefined {
  if (!value) return undefined;
  if (/^\d+$/.test(value)) return Number(value);
  if (value === 'true') return true;
  if (value === 'false') return false;
  return value;
}

function multiInstance(env: NodeJS.ProcessEnv): boolean {
  if (env.MULTI_INSTANCE === 'true') return true;
  if (env.NODE_APP_INSTANCE !== undefined) return true; // PM2 cluster mode
  const concurrency = parseInt(env.WEB_CONCURRENCY || '1', 10);
  return Number.isFinite(concurrency) && concurrency > 1;
}

export function checkDeployment(env: NodeJS.ProcessEnv = process.env): DeploymentCheck {
  const errors: string[] = [];
  const warnings: string[] = [];
  const production = env.NODE_ENV === 'production';

  if (env.TRUST_PROXY === 'true') {
    const msg =
      'TRUST_PROXY=true trusts every X-Forwarded-For entry, so clients can choose their own address. ' +
      'Set it to your proxy address or subnet (for example "loopback" or "10.0.0.0/8"), or a hop count.';
    if (production && env.TRUST_PROXY_ALLOW_ALL !== 'true')
      errors.push(`${msg} (TRUST_PROXY_ALLOW_ALL=true overrides this.)`);
    else warnings.push(msg);
  }

  if (!env.REDIS_URL) {
    if (multiInstance(env)) {
      errors.push(
        'More than one server process is configured but REDIS_URL is not set. Replay protection and ' +
          'rate limits would be per process, so a replayed agent request could pass on another one. Set REDIS_URL.'
      );
    } else if (env.VERCEL) {
      warnings.push(
        'Running on Vercel without REDIS_URL. Vercel runs several copies of the server at once, and ' +
          'each keeps its own replay (nonce) store and rate-limit counters, so a replayed agent request ' +
          'sent to another copy is accepted. Set REDIS_URL (a free Upstash Redis from the Vercel ' +
          'Marketplace works) before relying on replay protection.'
      );
    } else if (production) {
      warnings.push(
        'REDIS_URL is not set, so replay protection and rate limits are kept in this process only. ' +
          'That is fine for one process; set REDIS_URL before running more than one.'
      );
    }
  }
  return { errors, warnings };
}

const PRIVATE = new net.BlockList();
PRIVATE.addSubnet('10.0.0.0', 8);
PRIVATE.addSubnet('172.16.0.0', 12);
PRIVATE.addSubnet('192.168.0.0', 16);
PRIVATE.addSubnet('127.0.0.0', 8);
PRIVATE.addSubnet('169.254.0.0', 16);
PRIVATE.addSubnet('100.64.0.0', 10);
PRIVATE.addAddress('::1', 'ipv6');
PRIVATE.addSubnet('fc00::', 7, 'ipv6');
PRIVATE.addSubnet('fe80::', 10, 'ipv6');

export function isPrivateAddress(address: string | undefined): boolean {
  if (!address) return false;
  const a =
    address.startsWith('::ffff:') && net.isIPv4(address.slice(7)) ? address.slice(7) : address;
  const family = net.isIP(a);
  if (family === 0) return false;
  return PRIVATE.check(a, family === 6 ? 'ipv6' : 'ipv4');
}

/**
 * Watch live traffic for a proxy setting that doesn't match how requests
 * arrive, and warn once:
 * - X-Forwarded-For arrives straight from a public address while the
 *   header is trusted by hop count or "true": clients can reach the app
 *   directly and set their own address.
 * - X-Forwarded-For arrives from a private address while TRUST_PROXY is not
 *   set: there is probably a proxy in front, so every client shares its address.
 */
export function proxyGuard(
  trust: ReturnType<typeof parseTrustProxy>,
  log: (msg: string) => void = console.warn
) {
  const warned = new Set<string>();
  const once = (key: string, msg: string) => {
    if (warned.has(key)) return;
    warned.add(key);
    log(msg);
  };
  const trustsBlindly = trust === true || typeof trust === 'number';
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (req.headers['x-forwarded-for']) {
      const peer = req.socket.remoteAddress;
      if (trustsBlindly && peer && !isPrivateAddress(peer)) {
        once(
          'direct',
          `TRUST_PROXY: a request with X-Forwarded-For came straight from public address ${peer}. ` +
            'Clients can reach this server without the proxy and set their own address. ' +
            'Set TRUST_PROXY to the proxy address or subnet, or block direct access.'
        );
      } else if (!trust && isPrivateAddress(peer)) {
        once(
          'unset',
          'TRUST_PROXY: requests arrive through a proxy but TRUST_PROXY is not set, so every client ' +
            'shares the proxy address for the bot gate and rate limits. Set TRUST_PROXY to the proxy address.'
        );
      }
    }
    next();
  };
}
