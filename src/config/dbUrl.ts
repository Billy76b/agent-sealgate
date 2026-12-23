/**
 * Database URL settings for serverless hosts (Vercel and the like).
 *
 * Each function instance opens its own connections, so a normal pool size
 * quickly runs a small database out of connections. On a serverless host
 * (VERCEL is set, or SERVERLESS=true) this adds, only where the URL doesn't
 * already say otherwise:
 *
 * - connection_limit: DB_CONNECTION_LIMIT, or 3, per Prisma client
 * - connect_timeout=15: a free Neon database sleeps when idle and takes a
 *   moment to wake
 * - pgbouncer=true when the host is a connection pooler ("-pooler" in the
 *   name, as Neon's pooled URL has), which Prisma needs behind PgBouncer
 * - sslmode=require when the URL asks for no TLS or only prefers it: a
 *   serverless function always talks to its database over the internet
 * - sslaccept=strict, so Prisma checks the database's certificate instead of
 *   its default of accepting any certificate
 *
 * Anywhere else the URL is returned unchanged.
 */
export function isServerless(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.VERCEL) || env.SERVERLESS === 'true';
}

export function serverlessDbUrl(
  url: string | undefined,
  env: NodeJS.ProcessEnv = process.env
): string | undefined {
  if (!url || !isServerless(env)) return url;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return url;
  }
  if (!/^postgres(ql)?:$/.test(parsed.protocol)) return url;

  const params = parsed.searchParams;
  if (!params.has('connection_limit')) {
    const limit = parseInt(env.DB_CONNECTION_LIMIT || '3', 10);
    params.set('connection_limit', String(Number.isFinite(limit) && limit > 0 ? limit : 3));
  }
  if (!params.has('connect_timeout')) params.set('connect_timeout', '15');
  if (parsed.hostname.includes('-pooler') && !params.has('pgbouncer')) {
    params.set('pgbouncer', 'true');
  }
  return requireVerifiedTls(parsed).toString();
}

const WEAK_SSL_MODES = new Set(['', 'disable', 'allow', 'prefer']);

/** Forces TLS and a certificate check on a parsed Postgres URL. */
function requireVerifiedTls(parsed: URL): URL {
  const params = parsed.searchParams;
  if (WEAK_SSL_MODES.has(params.get('sslmode') ?? '')) params.set('sslmode', 'require');
  if (!params.has('sslaccept')) params.set('sslaccept', 'strict');
  return parsed;
}
