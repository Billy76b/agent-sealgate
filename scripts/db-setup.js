#!/usr/bin/env node
/**
 * Creates or updates the tables for both databases:
 *   1. the control database at DATABASE_URL
 *   2. the tenant database at TENANT_DATABASE_URL, or, if that is unset, a
 *      "tenant" schema inside DATABASE_URL (the same default the server uses)
 *
 * When DATABASE_URL_UNPOOLED is set (Neon on Vercel sets it), that direct
 * connection is used instead of the pooled DATABASE_URL, because schema
 * changes need a direct connection.
 *
 * Reads .env if present. Usage: npm run db:setup
 */
'use strict';

const { execFileSync } = require('child_process');
const path = require('path');

require('dotenv').config();

/**
 * On Vercel, insists on TLS with a certificate check (Prisma accepts any
 * certificate by default). Elsewhere, such as a local database, the URL is
 * used as given.
 */
function strictTls(url) {
  if (!url || !process.env.VERCEL) return url;
  const parsed = new URL(url);
  const mode = parsed.searchParams.get('sslmode') || '';
  if (['', 'disable', 'allow', 'prefer'].includes(mode))
    parsed.searchParams.set('sslmode', 'require');
  if (!parsed.searchParams.has('sslaccept')) parsed.searchParams.set('sslaccept', 'strict');
  return parsed.toString();
}

const base = strictTls(process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL);
if (!base) {
  console.error('DATABASE_URL is not set. Copy .env.example to .env and fill it in.');
  process.exit(1);
}

function tenantUrl() {
  if (process.env.TENANT_DATABASE_URL_UNPOOLED)
    return strictTls(process.env.TENANT_DATABASE_URL_UNPOOLED);
  if (process.env.TENANT_DATABASE_URL) return strictTls(process.env.TENANT_DATABASE_URL);
  const url = new URL(base);
  url.searchParams.set('schema', 'tenant');
  return url.toString();
}

const prisma = path.join(__dirname, '..', 'node_modules', 'prisma', 'build', 'index.js');

function push(label, databaseUrl, schemaArgs) {
  console.log(`\n> ${label}`);
  execFileSync(process.execPath, [prisma, 'db', 'push', '--skip-generate', ...schemaArgs], {
    stdio: 'inherit',
    env: { ...process.env, DATABASE_URL: databaseUrl },
  });
}

push('Control database', base, []);
push('Tenant database', tenantUrl(), ['--schema', 'prisma/tenant/schema.prisma']);
console.log('\nDatabase ready.');
