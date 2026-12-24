# Deploying Agent Sealgate on Vercel

The repo deploys to Vercel as one serverless function (`api/index.ts`) that runs the whole Express app. A free Neon Postgres from the Vercel Marketplace is enough for the database. Nothing else is required.

## What the repo already does for Vercel

- `vercel.json` installs with dev dependencies, runs `npm run vercel-build` (which builds both Prisma clients and, on a production build with a database connected, creates or updates the tables; Prisma refuses changes that would lose data, so those fail the build instead; `SKIP_DB_SETUP=true` turns this off), sends every path to the function, and ships the bot lists in `config/bots`, the dashboard's pages in `dashboard` and the generated tenant client with it. Functions may run up to 60 seconds.
- Both Prisma schemas build engines for your own machine and for Vercel (`rhel-openssl-3.0.x`).
- On Vercel (the `VERCEL` variable is set), database URLs get a small pool (`connection_limit=3`, or `DB_CONNECTION_LIMIT`), a 15 second connect timeout so a sleeping free database can wake, and `pgbouncer=true` when the URL points at a pooler. Settings already in the URL are kept.
- `npm run db:setup` uses `DATABASE_URL_UNPOOLED` when it is set, because schema changes need a direct connection. Neon's integration sets it.
- The function runs the same settings check as the standalone server and refuses to serve on a setting that weakens the protections.
- `package.json` pins Node to 20 or 22, so Vercel runs Node 22.

## Steps

1. Install the Vercel CLI and sign in: `npm i -g vercel`, then `vercel login`.
2. From the repo folder, link a new project: `vercel link`.
3. Add a Neon database: in the Vercel dashboard, open **Storage**, choose **Neon**, pick the free plan, and connect it to this project for Production. That sets `DATABASE_URL` (pooled) and `DATABASE_URL_UNPOOLED` (direct).
4. The first production deploy creates the tables. To create them yourself instead, run the setup script with the project's Production settings:
   ```bash
   vercel env run -e production -- npm run db:setup
   ```
   If that can't read the database URLs, copy the direct connection string from the Neon dashboard into `DATABASE_URL_UNPOOLED` in your local `.env` and run `npm run db:setup`. Run it again whenever the Prisma schemas change.
5. Add the settings below with `vercel env add NAME production`. Mark every secret as Sensitive with `--sensitive`, so its value can't be read back from the dashboard or the API.
6. Deploy: `vercel deploy --prod`. Vercel builds on its own machines, so the Linux engine is built there.
7. Check it: `https://<your-project>.vercel.app/health` should answer 200.
8. Open `https://<your-project>.vercel.app/dashboard` and sign in. To see every gate decision, copy the account ID from its Account page into `DASHBOARD_OPERATOR_IDS` and redeploy.

## Settings

Generate each secret with `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`.

| Variable | Sensitive | Value |
| --- | --- | --- |
| `DATABASE_URL`, `DATABASE_URL_UNPOOLED` | set by Neon | Pooled and direct Neon URLs |
| `NODE_ENV` | no | `production` |
| `SIGNING_KEY_SEED` | yes | 32 random bytes, base64. Your issuer key: keep it stable and secret |
| `JWT_SECRET`, `JWT_REFRESH_SECRET` | yes | Two different random values |
| `ADMIN_SECRET` | yes | Random value, needed to revoke artifacts |
| `HEALTH_TOKEN` | yes | Random value, protects `/health/detailed` |
| `API_KEY_PEPPER` | yes | Random value mixed into stored API key hashes. Set it before the first sign-up: changing it later stops every key |
| `PROVENANCE_HMAC_KEY` | yes | Optional, signs the provenance block |
| `CORS_ORIGIN` | no | The site allowed to call the API from a browser, for example `https://your-project.vercel.app` |
| `APP_URL`, `WEB_URL` | no | The public address of the server |
| `TRUST_PROXY` | no | `1`. Vercel replaces `X-Forwarded-For` with the client's address, so one hop is right |
| `DASHBOARD_OPERATOR_IDS` | no | Optional. Account IDs that may see every gate decision on the dashboard |
| `GATE_LOG_DAYS` | no | Optional. Days to keep gate decisions, default 30 |
| `REDIS_URL` | yes | Optional but recommended, see below |
| LLM keys (`ANTHROPIC_API_KEY` and others) | yes | Optional, only for Generate, Studio and the LLM review layers |

Leave `SIGNING_KEY_SEED_FILE` unset on Vercel: functions have no secret files, so use `SIGNING_KEY_SEED` as a Sensitive variable.

The dashboard's pages live in `dashboard/`, not `public/`, on purpose: Vercel serves `public/` by itself, without the security headers this server adds.

## Limits to know about

- **Replay protection and rate limits need Redis on Vercel.** Vercel runs several copies of the function at once. Without `REDIS_URL`, each copy keeps its own nonce store and counters, so a replayed signed agent request sent to another copy is accepted, and rate limits are per copy. The function logs a warning. A free Upstash Redis from the Vercel Marketplace works: set its `rediss://` URL as `REDIS_URL`.
- **Bot IP lists refresh at each cold start** (and daily on a warm copy) when `NODE_ENV=production`. Set `BOT_GATE_AUTO_REFRESH=false` to use only the bundled lists.
- **Per-user Neon branches** (`NEON_API_KEY`, `NEON_PROJECT_ID`, `NEON_TEMPLATE_BRANCH_ID`) stay off unless all three are set. Neon's integration sets `NEON_PROJECT_ID` only, so users share the tenant schema.
- **Preview deployments** don't get the Production settings unless you add them for Preview too.

## Adding your own domain

```bash
vercel domains add api.example.com
```

Then add the DNS record Vercel shows, and update `CORS_ORIGIN`, `APP_URL` and `WEB_URL` to the new address and redeploy.
