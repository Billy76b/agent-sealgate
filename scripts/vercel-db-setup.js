#!/usr/bin/env node
/**
 * Runs during a Vercel production build: creates or updates the tables with
 * `npm run db:setup` when a database is connected. Prisma's db push refuses
 * changes that would lose data, so such a change fails the build instead of
 * touching the data. Then scripts/db-lockdown.js takes table access away from
 * every other database login. Set SKIP_DB_SETUP=true to leave the database
 * alone.
 */
'use strict';

const { execFileSync } = require('child_process');
const path = require('path');

const env = process.env;
if (env.SKIP_DB_SETUP === 'true') {
  console.log('db setup: skipped (SKIP_DB_SETUP=true)');
} else if (env.VERCEL_ENV !== 'production') {
  console.log(`db setup: skipped (not a production build: ${env.VERCEL_ENV || 'local'})`);
} else if (!env.DATABASE_URL_UNPOOLED && !env.DATABASE_URL) {
  console.log('db setup: skipped (no database connected yet)');
} else {
  execFileSync(process.execPath, [path.join(__dirname, 'db-setup.js')], { stdio: 'inherit' });
  execFileSync(process.execPath, [path.join(__dirname, 'db-lockdown.js')], { stdio: 'inherit' });
}
