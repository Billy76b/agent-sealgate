import { isServerless, serverlessDbUrl } from '../../src/config/dbUrl';
import { checkDeployment } from '../../src/config/deploymentCheck';

describe('serverlessDbUrl', () => {
  const pooled = 'postgresql://u:p@ep-cool-1-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require';
  const direct = 'postgresql://u:p@ep-cool-1.us-east-2.aws.neon.tech/neondb?sslmode=require';

  it('leaves the URL alone off serverless hosts', () => {
    expect(isServerless({})).toBe(false);
    expect(serverlessDbUrl(pooled, {})).toBe(pooled);
    expect(serverlessDbUrl(undefined, { VERCEL: '1' })).toBeUndefined();
  });

  it('adds a small pool, a wake-up timeout and pgbouncer=true for a pooled URL on Vercel', () => {
    const url = new URL(serverlessDbUrl(pooled, { VERCEL: '1' }) as string);
    expect(url.searchParams.get('sslmode')).toBe('require');
    expect(url.searchParams.get('connection_limit')).toBe('3');
    expect(url.searchParams.get('connect_timeout')).toBe('15');
    expect(url.searchParams.get('pgbouncer')).toBe('true');
  });

  it('does not add pgbouncer to a direct URL, and honours SERVERLESS and DB_CONNECTION_LIMIT', () => {
    const url = new URL(
      serverlessDbUrl(direct, { SERVERLESS: 'true', DB_CONNECTION_LIMIT: '1' }) as string
    );
    expect(url.searchParams.get('pgbouncer')).toBeNull();
    expect(url.searchParams.get('connection_limit')).toBe('1');
    const bad = new URL(
      serverlessDbUrl(direct, { VERCEL: '1', DB_CONNECTION_LIMIT: 'x' }) as string
    );
    expect(bad.searchParams.get('connection_limit')).toBe('3');
  });

  it('keeps settings the URL already has', () => {
    const own = `${pooled}&connection_limit=9&connect_timeout=5&pgbouncer=false`;
    const url = new URL(serverlessDbUrl(own, { VERCEL: '1' }) as string);
    expect(url.searchParams.get('connection_limit')).toBe('9');
    expect(url.searchParams.get('connect_timeout')).toBe('5');
    expect(url.searchParams.get('pgbouncer')).toBe('false');
  });

  it('requires TLS with a certificate check on Vercel', () => {
    const url = new URL(serverlessDbUrl(pooled, { VERCEL: '1' }) as string);
    expect(url.searchParams.get('sslaccept')).toBe('strict');
    for (const mode of ['', '&sslmode=disable', '&sslmode=prefer']) {
      const bare = `postgresql://u:p@ep-cool-1.us-east-2.aws.neon.tech/neondb?x=1${mode}`;
      const forced = new URL(serverlessDbUrl(bare, { VERCEL: '1' }) as string);
      expect(forced.searchParams.get('sslmode')).toBe('require');
      expect(forced.searchParams.get('sslaccept')).toBe('strict');
    }
    const own = new URL(
      serverlessDbUrl(`${direct}&sslaccept=accept_invalid_certs`, { VERCEL: '1' }) as string
    );
    expect(own.searchParams.get('sslaccept')).toBe('accept_invalid_certs');
  });

  it('returns anything that is not a Postgres URL unchanged', () => {
    expect(serverlessDbUrl('not a url', { VERCEL: '1' })).toBe('not a url');
    expect(serverlessDbUrl('mysql://h/db', { VERCEL: '1' })).toBe('mysql://h/db');
  });
});

describe('checkDeployment on Vercel', () => {
  it('warns that replay protection is per copy without REDIS_URL', () => {
    const result = checkDeployment({ VERCEL: '1', NODE_ENV: 'production' });
    expect(result.errors).toEqual([]);
    expect(result.warnings[0]).toMatch(/Vercel/);
    expect(checkDeployment({ VERCEL: '1', REDIS_URL: 'rediss://x' }).warnings).toEqual([]);
  });
});
