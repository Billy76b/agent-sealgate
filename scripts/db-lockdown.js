#!/usr/bin/env node
/**
 * Runs after the tables are created on a Vercel production build.
 *
 * Some hosted Postgres plans (Neon's Data API, for one) can publish the
 * database over HTTP and grant its "authenticated" and "anonymous" roles
 * access to every table. Agent Sealgate never uses that, so this:
 *
 * - takes every grant on Agent Sealgate's tables away from those roles and
 *   from PUBLIC, including grants on tables made later
 * - turns on row level security, with no policies, on every table this
 *   database login owns. The server connects as that owner, and an owner is
 *   not bound by row level security, so the server is unaffected while any
 *   other login reads nothing.
 *
 * Safe to run again. Covers the "public" and "tenant" schemas.
 */
'use strict';

const { execFileSync } = require('child_process');
const path = require('path');

const SQL = `
DO $lockdown$
DECLARE
  t record;
  r text;
  s text;
BEGIN
  FOR t IN
    SELECT schemaname, tablename FROM pg_tables
    WHERE schemaname IN ('public', 'tenant') AND tableowner = current_user
  LOOP
    EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', t.schemaname, t.tablename);
    EXECUTE format('REVOKE ALL ON TABLE %I.%I FROM PUBLIC', t.schemaname, t.tablename);
  END LOOP;
  FOREACH r IN ARRAY ARRAY['authenticated', 'anonymous'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      FOREACH s IN ARRAY ARRAY['public', 'tenant'] LOOP
        IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = s) THEN
          EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', s, r);
          EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', s, r);
          EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I REVOKE ALL ON TABLES FROM %I', s, r);
          EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I REVOKE ALL ON SEQUENCES FROM %I', s, r);
        END IF;
      END LOOP;
    END IF;
  END LOOP;
END
$lockdown$;
`;

/** Same TLS rule as db-setup.js: on Vercel, TLS with a certificate check. */
function strictTls(url) {
  if (!process.env.VERCEL) return url;
  const parsed = new URL(url);
  const mode = parsed.searchParams.get('sslmode') || '';
  if (['', 'disable', 'allow', 'prefer'].includes(mode))
    parsed.searchParams.set('sslmode', 'require');
  if (!parsed.searchParams.has('sslaccept')) parsed.searchParams.set('sslaccept', 'strict');
  return parsed.toString();
}

function lockdown(
  url,
  prismaCli = path.join(__dirname, '..', 'node_modules', 'prisma', 'build', 'index.js')
) {
  execFileSync(process.execPath, [prismaCli, 'db', 'execute', '--stdin', '--url', strictTls(url)], {
    input: SQL,
    stdio: ['pipe', 'inherit', 'inherit'],
  });
}

module.exports = { SQL, lockdown };

if (require.main === module) {
  const urls = new Set(
    [
      process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL,
      process.env.TENANT_DATABASE_URL_UNPOOLED || process.env.TENANT_DATABASE_URL,
    ].filter(Boolean)
  );
  for (const url of urls) lockdown(url);
  console.log('Database locked down: other database logins have no access to the tables.');
}
