import {
  checkDeployment,
  isPrivateAddress,
  parseTrustProxy,
  proxyGuard,
} from '../../src/config/deploymentCheck';
import type { NextFunction, Request, Response } from 'express';

describe('checkDeployment', () => {
  it('refuses TRUST_PROXY=true in production unless explicitly allowed, and warns elsewhere', () => {
    expect(
      checkDeployment({ NODE_ENV: 'production', TRUST_PROXY: 'true', REDIS_URL: 'redis://x' })
        .errors[0]
    ).toMatch(/choose their own address/);
    expect(
      checkDeployment({
        NODE_ENV: 'production',
        TRUST_PROXY: 'true',
        TRUST_PROXY_ALLOW_ALL: 'true',
        REDIS_URL: 'redis://x',
      })
    ).toEqual({ errors: [], warnings: [expect.stringMatching(/X-Forwarded-For/)] });
    expect(checkDeployment({ TRUST_PROXY: 'true' }).warnings).toHaveLength(1);
    expect(
      checkDeployment({ NODE_ENV: 'production', TRUST_PROXY: 'loopback', REDIS_URL: 'redis://x' })
    ).toEqual({
      errors: [],
      warnings: [],
    });
  });

  it('refuses several processes without a shared replay store', () => {
    for (const env of [
      { MULTI_INSTANCE: 'true' },
      { WEB_CONCURRENCY: '4' },
      { NODE_APP_INSTANCE: '0' },
    ]) {
      expect(checkDeployment(env).errors[0]).toMatch(/REDIS_URL/);
      expect(checkDeployment({ ...env, REDIS_URL: 'redis://x' }).errors).toEqual([]);
    }
    expect(checkDeployment({ NODE_ENV: 'production' }).warnings[0]).toMatch(/this process only/);
    expect(checkDeployment({ WEB_CONCURRENCY: 'x' })).toEqual({ errors: [], warnings: [] });
  });

  it('parses TRUST_PROXY values', () => {
    expect(parseTrustProxy(undefined)).toBeUndefined();
    expect(parseTrustProxy('2')).toBe(2);
    expect(parseTrustProxy('true')).toBe(true);
    expect(parseTrustProxy('false')).toBe(false);
    expect(parseTrustProxy('loopback, 10.0.0.0/8')).toBe('loopback, 10.0.0.0/8');
  });

  it('tells private addresses from public ones', () => {
    for (const a of [
      '10.1.2.3',
      '172.20.0.1',
      '192.168.1.1',
      '127.0.0.1',
      '::1',
      '::ffff:127.0.0.1',
      'fd00::1',
      'fe80::1',
      '100.64.0.1',
    ]) {
      expect(isPrivateAddress(a)).toBe(true);
    }
    for (const a of ['8.8.8.8', '2001:4860::8888', '::ffff:8.8.8.8', 'nonsense', undefined]) {
      expect(isPrivateAddress(a)).toBe(false);
    }
  });
});

describe('proxyGuard', () => {
  const req = (peer: string, xff?: string) =>
    ({
      headers: xff ? { 'x-forwarded-for': xff } : {},
      socket: { remoteAddress: peer },
    }) as unknown as Request;
  const run = (guard: ReturnType<typeof proxyGuard>, r: Request) => {
    const next = jest.fn() as NextFunction;
    guard(r, {} as Response, next);
    expect(next).toHaveBeenCalled();
  };

  it('warns once when a trusted forwarded header comes straight from the internet', () => {
    const log = jest.fn();
    const guard = proxyGuard(1, log);
    run(guard, req('10.0.0.5', '8.8.8.8'));
    expect(log).not.toHaveBeenCalled();
    run(guard, req('203.0.113.9', '1.2.3.4'));
    run(guard, req('203.0.113.9', '1.2.3.4'));
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0][0]).toMatch(/straight from public address/);
  });

  it('warns once when a proxy is in front but TRUST_PROXY is not set', () => {
    const log = jest.fn();
    const guard = proxyGuard(undefined, log);
    run(guard, req('203.0.113.9'));
    run(guard, req('127.0.0.1', '8.8.8.8'));
    run(guard, req('127.0.0.1', '8.8.8.8'));
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0][0]).toMatch(/not set/);
  });

  it('stays quiet when TRUST_PROXY names the proxy', () => {
    const log = jest.fn();
    const guard = proxyGuard('loopback', log);
    run(guard, req('203.0.113.9', '1.2.3.4'));
    run(guard, req('127.0.0.1', '1.2.3.4'));
    expect(log).not.toHaveBeenCalled();
  });
});
