# Agent Sealgate

Agent Sealgate reviews, signs and verifies the instruction files that AI coding agents load, such as Claude Code slash commands, sub-agents, skills, MCP server configs, custom GPT instructions and Gemini extensions. The goal is simple: if someone tampers with a signed file, the signature check fails before an agent ever reads it.

It also gives agents an identity. An agent gets its own key, a named owner and a seal over the signed instruction files it runs, and it signs every request it makes. If any of its instruction files changes, its seal changes and sites stop recognising it as that agent. A bot gate puts this to work: it blocks every automated client that can't prove who it is.

> Agent Sealgate is free and open source. You run your own instance and hold your own signing key.
>
> Status: working prototype. The API, signing, the scan pipeline and the verifier tools exist and have unit tests. It has not been security-audited. See [THREAT_MODEL.md](THREAT_MODEL.md) for what it does and does not protect against.

## How it works

1. **Review.** You submit an instruction file: JSON, Markdown or plain text. A scan pipeline checks it:
   - **Static rules (L1):** regex checks for code execution, data theft, prompt-injection phrases, XSS and SQL patterns, missing fields, over-broad tool access and ways agent files are abused (redirected API traffic, disabled approvals, download-and-run). XSS and SQL patterns apply to JSON only. Any high-severity hit blocks the file.
   - **Fingerprint (L5):** a SHA-256 of the file is checked against known-good and known-bad lists.
   - **Optional outside scanners:** Lakera Guard, Azure Prompt Shield, OpenAI Moderation and VirusTotal, each used only if its API key is set.
   - **Optional LLM review ("Studio" mode):** one model reads the file for intent, another walks through what it would do, and a consensus step combines the verdicts. Turn it on with `ENABLE_SEMANTIC_SCAN=true` and an LLM provider key.
2. **Mint.** A file that passes (or passes with warnings) can be minted once. For JSON, Agent Sealgate adds a `_provenance` block, optionally an HMAC over it, and signs the result with Ed25519. Markdown and text are signed as they are, with their path and the warnings you accepted.
3. **Verify.** Anyone holding the minted manifest (`*.sealgate.json`) can check the Ed25519 signature offline, and ask your Agent Sealgate server whether the artifact was revoked.
4. **Identify.** An agent registers with its own key, its owner and the minted files it runs. It signs its HTTP requests, and a site checks the signature, the owner and the seal before it lets the agent in. See [Agent identity](#agent-identity).
5. **Gate.** The bot gate middleware lets through browsers, signed agents and known crawlers coming from their own published IP ranges, and blocks every other automated client. See [Bot gate](#bot-gate).

## What's in this repo

| Path | What it is |
| --- | --- |
| `src/` | Express API (TypeScript): auth, generate, review, mint, studio, verify, usage |
| `src/agents/` | The scan pipeline and each scanning layer |
| `prisma/schema.prisma` | Control-plane database: users, API keys, audit log, tenant registry |
| `prisma/tenant/schema.prisma` | Per-tenant database: artifacts, reviews, fingerprints, scan results |
| `packages/agent-sealgate-verify` | Zero-dependency library: artifact verifier (`agent-sealgate-verify`) and agent signing and verifying (`agent-sealgate-verify/agent`) |
| `packages/agent-sealgate-scan` | CLI that finds `*.sealgate.json` files and verifies them (`sealgate-scan.js`), and seals a file (`sealgate-seal.js`) |
| `packages/agent-sealgate-action` | GitHub Action wrapper around the same check (`npm run build:action` rebuilds its committed `dist/index.js`) |
| `dashboard/` | The dashboard's pages: plain HTML, CSS and JavaScript modules, served at `/dashboard` |
| `config/bots/` | Known bots (name pattern, IP range source, reverse-DNS domains) for the bot gate |
| `scripts/update-bot-ranges.js` | Downloads each known bot's published IP ranges (`npm run bots:update`) |
| `tests/` | Jest unit and integration tests |

## Run it yourself

Agent Sealgate runs entirely on your own computer. It needs Node.js 20+ and one PostgreSQL database. No paid service, hosted API or account with anyone is required.

```bash
git clone <this repo> agent-sealgate && cd agent-sealgate
npm install
docker compose up -d          # starts Postgres (or point DATABASE_URL at any Postgres you have)
cp .env.example .env
node -e "console.log('SIGNING_KEY_SEED=' + require('crypto').randomBytes(32).toString('base64'))" >> .env
echo "BOT_GATE_ALLOW_IPS=127.0.0.1,::1" >> .env   # lets curl on this computer past the bot gate
npm run prisma:generate       # builds both database clients
npm run db:setup              # creates the tables
npm run dev                   # or: npm run build && npm start
```

Check it: `curl localhost:3000/health/detailed` should show `"database": true` and `"redis": "disabled"`.

The bot gate is on by default and blocks command-line clients such as curl unless they sign as an agent or send an API key. The allow-list line above lets curl through from your own computer only; leave it out on a public server.

`SIGNING_KEY_SEED` is your issuer key. Keep it secret and keep it stable: anything you mint is signed with it, and its public half is the key verifiers trust. If you leave it unset in development, a new random key is made at every start and older signatures stop verifying.

To run it on Vercel with a free Neon database instead, see [DEPLOY_VERCEL.md](DEPLOY_VERCEL.md).

### Keeping the signing key

Whoever holds the signing key can mint files every verifier trusts, so keep it out of the repo and out of plain environment files on a shared server.

- **Use a file your secret store provides.** Set `SIGNING_KEY_SEED_FILE` to a file holding the base64 seed, such as a Docker or Kubernetes secret mounted under `/run/secrets/`, or a file your cloud's secret manager writes at start. Only the server's user may read it (`chmod 600`); the server refuses to start if others can. It is used before `SIGNING_KEY_SEED`.
- **Every key has an ID.** The `kid` is the RFC 7638 thumbprint of the public key. Mint replies, saved manifests and verify replies carry it as `keyId`, and `GET /api/keys` lists the current key, any older keys still trusted, and revoked key IDs.
- **To rotate:** make a new seed, put the old public key in `SEALGATE_TRUSTED_KEYS` so files signed with it keep verifying, restart with the new seed, and re-mint files over time. Then drop the old key from the list.
- **If a key leaks:** put its public key (not its key ID, which is ignored there) in `SEALGATE_REVOKED_KEYS` on the server and on every verifier (the library, CLI and Action read the same variable, or take the `revokedKeys` option). A revoked key is refused even if it is also listed as trusted or is the server's own, then rotate as above and re-mint. Full steps: [KEY-ROTATION.md](KEY-ROTATION.md).

### A first artifact

```bash
# 1. Sign up. The reply holds your API key. It is shown this one time only.
curl -s -X POST localhost:3000/api/auth/register -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"a-long-password-1!","name":"You"}'

# 2. Review a file
curl -s -X POST localhost:3000/api/review -H "X-API-Key: <your key>" -H 'content-type: application/json' \
  -d '{"type":"SLASH_COMMAND","platform":"CLAUDE_CODE","code":"{\"name\":\"test\",\"description\":\"Run tests\",\"prompt\":\"Run npm test\"}"}'

# 3. Mint it, using the reviewId from step 2
curl -s -X POST localhost:3000/api/mint -H "X-API-Key: <your key>" -H 'content-type: application/json' \
  -d '{"reviewId":"<reviewId>"}'
```

**API keys are stored only as a hash.** The server keeps a SHA-256 of each key (an HMAC with `API_KEY_PEPPER` when you set one, which you should keep outside the database), plus its first few characters so you can tell keys apart. A database leak doesn't give anyone working keys, and the server can't show you a key again: if you lose it, get a new one with `POST /api/auth/rotate-key` (with a JWT from `POST /api/auth/login/jwt`), which also stops the old key.

The mint reply has a `manifest` object. Save `manifest.code` as your file (say `test.json`) and the whole `manifest` as `test.json.sealgate.json` next to it. The verifier then checks both, as shown below.

### What is optional

Everything below is off unless you set its variable. The feature is skipped, and the rest keeps working.

| Service | Variable | Without it |
| --- | --- | --- |
| Redis | `REDIS_URL` | Rate-limit counters are kept in memory. Fine for one server. |
| Separate tenant database | `TENANT_DATABASE_URL` | Artifacts and reviews go in a `tenant` schema inside `DATABASE_URL`. |
| Neon (a database branch per user) | `NEON_API_KEY`, `NEON_PROJECT_ID`, `NEON_TEMPLATE_BRANCH_ID` | All users share the tenant database. |
| LLM providers | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_API_KEY`, `MISTRAL_API_KEY` | Generate and Studio return an error. Review, Mint and Verify still work. |
| LLM review layers | `ENABLE_SEMANTIC_SCAN=true` plus a provider key | Only the static and fingerprint layers run. |
| Outside scanners | `LAKERA_API_KEY`, `AZURE_CONTENT_SAFETY_KEY`, `VIRUSTOTAL_API_KEY`, `OPENAI_API_KEY` | That scanner is skipped. |
| Email | `SENDGRID_API_KEY` | Password-reset mail is logged instead of sent. |
| Error tracking | `SENTRY_DSN` | Errors go to the console only. |
| Provenance HMAC | `PROVENANCE_HMAC_KEY` | The `_provenance` block is not HMAC-signed (the Ed25519 signature still is). |

The `api/` folder is an optional entry point for Vercel. You don't need it to run Agent Sealgate.

### Tests

```bash
npm run test:unit           # no database needed
npm run test:ui             # the dashboard's pages, no database needed
npm test                    # everything, with the 80% coverage check
```

The integration tests need two empty databases, `sealgate_test` and `sealgate_tenant_test`, with user and password `test`, plus Redis on port 6379 (they test the Redis path too). Override them with `DATABASE_URL_TEST`, `TENANT_DATABASE_URL_TEST` and `REDIS_URL_TEST`. The CI workflow in `.github/workflows/ci.yml` sets these up the same way.

## Verifying an artifact

The verifier library and scanner **are not published to npm**, so don't install them by name. Use the copies in your clone of this repo. To make `require('agent-sealgate-verify')` work in your own project, install it from that folder:

```bash
npm install /path/to/agent-sealgate/packages/agent-sealgate-verify
```

```js
const { verify } = require('agent-sealgate-verify');
const result = await verify(require('./my-command.sealgate.json'), {
  trustedKeys: ['<issuer public key, base64>'],
});
// { valid: true, revoked: false, warnings: [] }
```

Or from the command line:

```bash
node /path/to/agent-sealgate/packages/agent-sealgate-scan/bin/sealgate-scan.js .claude --trusted-key <issuer public key, base64>
# or set SEALGATE_TRUSTED_KEYS=key1,key2 and leave out --trusted-key
# add --api-url http://localhost:3000 to also check revocation against your server
```

**Revocation needs your server's address.** There is no central Agent Sealgate service. Signature checks work fully offline. To also check whether an artifact was revoked, point the verifier at your own server: `apiUrl` in the library, `--api-url` or `SEALGATE_API_URL` for the CLI, or the Action's `api-url` input. Without one, revocation is skipped with a warning. Use `requireRevocation: true` (library) or `--strict-revocation` (CLI) to fail instead. With an address set, a check that can't get an answer fails (`--lenient-revocation` lets the CLI pass it). The CLI accepts plain `http://` only for `localhost`; anything else must be `https://`.

**Trusted keys are required.** A manifest's own `publicKey` is never trusted on its say-so. Verification only passes when that key matches one you configured (the `trustedKeys` option, `--trusted-key`, `--trusted-keys-file`, the Action's `trusted-keys` input, or `SEALGATE_TRUSTED_KEYS`). With no keys configured, verification fails closed. New manifests use signature version 2, which also signs the artifact ID; version 1 manifests are rejected unless you turn legacy support on (`allowLegacy`, `--allow-legacy=true`, or the Action's `allow-legacy`).

**Set trusted users on a shared server.** Anyone who can sign up to a server can have it seal a file, so its key alone doesn't say who sealed it. List the userIds you accept: the `trustedUsers` option, `--trusted-user`, the Action's `trusted-users` input, or `SEALGATE_TRUSTED_USERS`. The CLI and Action also check that `X.sealgate.json` matches the file `X` next to it. See the threat model.

**Post-quantum signatures (optional).** With a second key configured, new seals carry an ML-DSA-65 (FIPS 204) signature beside the Ed25519 one. Old checkers ignore it. Checkers that pin the key with `trustedPqKeys`, `--trusted-pq-key` or `SEALGATE_TRUSTED_PQ_KEYS` require both, and need `@noble/post-quantum`. The GitHub Action and agent request signing are still Ed25519 only. The library has no independent audit, which is one reason Ed25519 stays required.

## Sealing agent files

Markdown and text files are sealed exactly as they are: the file is never changed, and the seal is written next to it as `<file>.sealgate.json`.

```bash
export SEALGATE_API_URL=https://your-sealgate.example SEALGATE_API_KEY=<your key>
node /path/to/agent-sealgate/packages/agent-sealgate-scan/bin/sealgate-seal.js CLAUDE.md --trusted-key <issuer public key>
```

The command shows what the review found. A file with a HIGH finding can't be sealed; MEDIUM warnings must be accepted, and the accepted list is signed into the seal. These files are recognised by path:

| File | Type |
| --- | --- |
| `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `.github/copilot-instructions.md` | Instructions |
| `.claude/rules/**/*.md`, `.cursor/rules/**/*.mdc`, `.github/instructions/**/*.instructions.md` | Rule |
| `.claude/commands/**/*.md`, `.github/prompts/*.prompt.md`, `.gemini/commands/**/*.toml` | Command |
| `.claude/agents/**/*.md`, `.github/agents/*.md` | Sub-agent |
| `SKILL.md` | Skill (the seal covers this one file only) |
| `.mcp.json` | MCP server |
| `.claude/settings.json`, `.cursor/mcp.json`, `.cursor/hooks.json`, `.vscode/mcp.json`, `.codex/config.toml` | Agent config |

For any other file, pass `--type OTHER --platform ANY --format MARKDOWN` (or `TEXT`). The **Generate** endpoint still makes JSON only.

Sealed text uses LF line endings. A Windows copy with CRLF still passes, and the check says so. To keep checkouts identical, add to `.gitattributes`:

```
*.md text eol=lf
*.mdc text eol=lf
```

In CI, require a seal on every agent file, so that deleting a seal can't hide a change:

```yaml
# Pin a full commit, not a branch, so the check can't change under you
- uses: Billy76b/agent-sealgate/packages/agent-sealgate-action@<commit sha>
  with:
    trusted-keys: <issuer public key>
    trusted-users: <your userId>
    api-url: https://your-sealgate.example
    scan-path: .
    require-agent-files: 'true'
    strict-path: 'true'
```

The CLI has the same options: `--require-agent-files`, `--require <path>`, `--strict-path`.

## Allowed actions

A sealed file can say what an agent may do. Put the list in the file's settings block, so it is signed with everything else and can't be changed without breaking the seal:

```markdown
---
sealgate-actions:
  read_invoice: allow
  send_payment: approve
  delete_records: deny
---
```

For a JSON file, use a top-level `"sealgate-actions"` object with the same names and values. Then ask before each action, in the tool that performs it:

```js
const { authorizeAction } = require('agent-sealgate-verify');
const { allowed, reason } = await authorizeAction(manifest, 'send_payment', {
  trustedKeys, trustedUsers, apiUrl, requireRevocation: true,
  approve: async (action) => askAPerson(action), // only for actions marked approve
});
if (!allowed) throw new Error(reason);
```

Anything not listed is refused. The review warns when a risky action (payment, delete, send, deploy) is marked `allow`. This only protects actions whose tool makes the check: a seal can't stop an agent by itself.

## Agent identity

An agent identity ties three things together:

1. **The agent's own Ed25519 key.** The agent makes it and keeps the private half. The server only ever sees the public key.
2. **A named owner.** The person or company that answers for the agent, plus the Agent Sealgate account that registered it.
3. **The seal.** A SHA-256 over the minted instruction files the agent runs (each file's exact bytes, or for Markdown and text its content with LF line endings and no BOM, listed by artifact ID). The agent recomputes it from the files it actually loaded and sends it, signed, with every request.

So the identity is more than a key. If someone edits the agent's instructions and the agent recomputes its seal from the files, the seal no longer matches the registered one and every check fails with "an instruction file changed since the agent was sealed", even though the key is still valid. The same happens when one of its sealed files is revoked or expires. To change the instructions on purpose, mint the new file and reseal the agent; the agent key must sign the new seal.

**The agent reports its own seal.** The server never sees its files, so an agent that sends the old hash on purpose, or anyone holding its key, still passes. A [separate signer](#separate-signer) takes that choice away from the agent.


### Register an agent

```js
const agent = require('agent-sealgate-verify/agent');

const keys = agent.generateAgentKeys();             // keep keys.privateKey secret
const files = [{ artifactId: '<id from /api/mint>', path: '.claude/commands/deploy.md' }];
const { sealHash } = agent.computeSeal(files);
const details = { publicKey: keys.publicKey, owner: 'Acme Ops', name: 'deploy-bot', sealHash };

await fetch('http://localhost:3000/api/agents', {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'X-API-Key': '<your key>' },
  body: JSON.stringify({
    ...details,
    artifactIds: files.map((f) => f.artifactId),
    proof: agent.signRegistration(details, keys.privateKey), // proves the agent holds the key
  }),
});
// → { data: { id: 'agt_…', keyid, sealHash, status: 'ACTIVE', sealedFiles: [...] } }
```

### Sign requests (agent side)

```js
const headers = agent.signRequest(
  { method: 'POST', url: 'https://shop.example/orders', body },
  { agentId: 'agt_…', privateKey, apiUrl: 'https://your-sealgate.example', sealFiles: files }
);
await fetch('https://shop.example/orders', { method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body });
```

`sealFiles` makes the library re-hash the files on every call, so a changed file is caught at once. Signatures last 60 seconds and carry a one-time nonce.

### Keep the agent key safe

The agent's private key is its identity, so keep it out of plain files where you can. `loadPrivateKey()` reads it from the operating system's own key store or from a locked-down file:

```js
// macOS Keychain (security) or Linux Secret Service (secret-tool)
const privateKey = agent.loadPrivateKey({ keychain: { service: 'agent-sealgate', account: 'deploy-bot' } });
// or a file only this user can read (refused if others can, so run chmod 600)
const privateKey2 = agent.loadPrivateKey({ file: '/run/secrets/deploy-bot.key' });
```

To store a key the first time: on macOS, `security add-generic-password -s agent-sealgate -a deploy-bot -w '<private key>'`; on Linux, `secret-tool store --label='deploy-bot' service agent-sealgate account deploy-bot` and paste the key. Windows isn't supported yet; use a file there, or `{ env: 'NAME' }` to read an environment variable.

### Verify the owner's domain

`owner` is a name you type, and nothing checks it. To show who really answers for an agent, prove you control a domain:

```bash
# The first call fails and tells you which DNS TXT record to add
curl -X POST https://your-sealgate.example/api/agents/agt_.../domain \
  -H "X-API-Key: $SEALGATE_API_KEY" -H "Content-Type: application/json" \
  -d '{"domain":"example.com"}'
```

Add the record at `_agent-sealgate.example.com`, then send the same call again. The agent's record then carries `verifiedDomain`. A site that needs an accountable owner should check it, for example `req.agent.verifiedDomain === 'partner.com'`.

- The server asks DNS again when its last check is over an hour old. A removed record drops the domain. If DNS can't be reached, the last result is shown for up to a day.
- It proves control of the domain, not who the person is. Look-alike domains are possible, so compare the whole name.
- `DELETE /api/agents/:id/domain` removes it.

To insist on it for a route, pass `allowedDomains`. An agent without one of those verified domains is refused:

```js
const result = await verifyAgentRequest(req, {
  apiUrl: 'https://your-sealgate.example',
  expectedAuthority: 'shop.example',
  allowedDomains: ['partner.com'],
});
```

With pinned records, the domain is only as fresh as the record you saved.

### Separate signer

A small program holds the key, reads the sealed files itself on every request and signs for the agent. An agent that is tricked into editing its instructions then can't hide it.

```json
{
  "apiUrl": "https://your-sealgate.example",
  "agentId": "agt_...",
  "keyFile": "agent.key",
  "files": [{ "artifactId": "...", "path": "AGENTS.md" }],
  "allowedOrigins": ["https://site-the-agent-calls.example"]
}
```

```bash
# the signer, run as a user the agent can't act as
export SEALGATE_SIGNER_TOKEN=$(openssl rand -hex 32)
node packages/agent-sealgate-verify/signer.js signer.json
```

```js
// the agent, which has the token but not the key
const { signViaSigner } = require('agent-sealgate-verify/signer');
const headers = await signViaSigner(request, {
  signerUrl: 'http://127.0.0.1:8791',
  token: process.env.SEALGATE_SIGNER_TOKEN,
});
```

Set `logFile` in the config to keep one line per request: time, outcome, method, address without its query string, a hash of the body and the seal. If the line can't be written, nothing is signed. `maxPerMinute` (default 60) caps how fast it signs. `keyEnv` names an environment variable to read the key from instead of `keyFile`. A ready-made two-container setup is in [examples/signer](examples/signer).

It listens on `127.0.0.1` by default (`SEALGATE_SIGNER_HOST`, `SEALGATE_SIGNER_PORT`) over plain HTTP, so don't expose it to a network you don't control.

What it does and doesn't cover:

- The agent must not be able to read the key or change the signer, its config or its environment. Run it as another user or in another container. In the same account it protects nothing.
- It checks the files on disk at the moment of signing, not what the model holds in memory. Mount the sealed files read-only for the agent.
- Anything holding the token can ask for signatures, for the listed sites only.
- Whoever runs both the agent and the signer can still cheat. The named owner and revocation cover that.

### Rotate or revoke an agent key

Rotate keys on a schedule, and at once if a host may have been copied. The agent keeps its ID, owner and seal; only the key changes.

```js
const next = agent.generateAgentKeys();
await fetch(`http://localhost:3000/api/agents/${agentId}/keys`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'X-API-Key': '<your key>' },
  body: JSON.stringify({
    publicKey: next.publicKey,
    proof: agent.signRotation(agentId, next.publicKey, sealHash, next.privateKey), // the NEW key signs
    overlapSeconds: 3600, // the old key keeps working this long (0 to 7 days, default 1 day)
  }),
});
```

Use `overlapSeconds: 0` when the old key may be stolen, so it stops at once. To cut off one old key early, call `POST /api/agents/:id/keys/:keyid/revoke`; the current key can't be revoked this way (rotate first, or revoke the whole agent). `GET /api/agents/revoked` lists revoked agents and keys, and the key directory only lists keys that still work.

### Check requests (site side)

Three ways, from simplest:

- **Ask your Agent Sealgate server:** `verifyWithServer(req, { apiUrl, expectedAuthority: 'shop.example' })`, which calls `POST /api/agents/verify`. The server also handles replay protection.
- **Check locally against your server:** `verifyAgentRequest(req, { apiUrl })` fetches the agent's key directory and public record, then checks everything in your process. Keep a shared `nonceStore` if you run more than one process.
- **Pinned records:** `verifyAgentRequest(req, { agents: [record] })` with agent records you saved yourself (as `GET /api/agents/:id` returns them). Add `revocationUrl: 'https://your-sealgate.example/api/agents/revoked'` and the library fetches the revocation list (kept for `revocationTtlSeconds`, 60 by default), so a revoked agent or key is refused within a minute. If the list can't be loaded and none was loaded before, the check fails closed. Without `revocationUrl` the check is fully offline and won't see later revocations.

`req` is `{ method, url, headers, body }` as your server received it, with the absolute URL and the raw body. Inside this API, the `requireAgentSignature()` middleware does the same and puts the agent's record on `req.agent`. `options.checks` takes extra checks that can refuse a request but never approve one.

A request passes only when: the signature verifies with the registered key, the agent isn't revoked, the signed `Agent-Seal` matches the registered seal, every sealed file is still valid, the signature is fresh, and its nonce hasn't been used.

### Standards

Request signatures follow the IETF Web Bot Auth draft ([draft-ietf-webbotauth-httpsig-protocol-01](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)), which builds on [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP Message Signatures: `tag="web-bot-auth"`, `alg="ed25519"`, a `keyid` that is the [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037) JWK SHA-256 thumbprint of the agent's key, and a `Signature-Agent` header pointing at the agent's key directory (`GET /api/agents/:id/directory`, served as `application/http-message-signatures-directory+json`). A site that already checks Web Bot Auth signatures can read the key from there.

Agent Sealgate's profile is stricter than the draft: it requires a nonce, limits a signature to 5 minutes, and requires the signature to cover `@method`, `@authority`, `@path`, `@query` (when there is a query), `content-digest` (when there is a body), `signature-agent` and the extra `agent-seal` header. The drafts are still changing, so expect small updates.

## Bot gate

`botGate()` is Express middleware for the front of any site or API (this API runs it too). In strict mode, the default, it decides like this:

| Request | Result |
| --- | --- |
| Valid agent signature from a registered, unrevoked agent with an unchanged seal | Passes, with `req.agent` set |
| Agent signature that fails (revoked, changed seal, replay, bad signature) | Blocked |
| User-Agent names a known bot, and the IP is in that bot's published ranges | Passes |
| User-Agent names a known bot, and reverse DNS of the IP ends in the bot's domain and resolves back to the same IP | Passes |
| User-Agent names a known bot from any other IP | Blocked as spoofed |
| Automated User-Agent (curl, python-requests, Go, Java, headless browsers, "bot", "crawler", empty, …) | Blocked as unverified |
| Browser User-Agent | Passes |

Blocked requests get `403` with `{"error":{"code":"BOT_NOT_VERIFIED"}}`. In this API, endpoints made for scripts skip the gate (`/health`, `/api/verify`, `/api/agents`, `/api/docs`, and the public studio verify, badge and revocation routes), and so do requests with a valid `X-API-Key`.

The known bots are in `config/bots/known-bots.json`: Google's crawlers, Bingbot, Applebot, DuckDuckGo's, Amazon's, OpenAI's, Anthropic's, Perplexity's, Common Crawl's and Mistral's. Each one points at the vendor's own published IP list. The repo bundles a copy of the shorter lists in `config/bots/ranges/`, read from the vendors on Dec 18, 2026. On a server with `NODE_ENV=production`, the gate downloads every list when it starts and again every day, so the lists don't go stale; a failed download keeps the list it already had. Google, DuckDuckGo and Amazon publish long lists, so those load on the first download (Google's crawlers can also pass by reverse DNS before then). For a server that can't reach the vendors, run `npm run bots:update` on a schedule instead.

| Variable | What it does |
| --- | --- |
| `BOT_GATE_MODE` | `strict` (default), `monitor` (log what would be blocked, block nothing) or `off` |
| `BOT_GATE_ALLOW_IPS` | Comma-separated IPs or CIDRs that always pass, such as your own uptime monitor |
| `BOT_GATE_CONFIG_DIR` | Use a different folder than `config/bots` |
| `BOT_GATE_AUTO_REFRESH` | Download each bot's published IP list at start and daily. On by default when `NODE_ENV=production`, off otherwise |
| `BOT_GATE_PLUGINS` | Comma-separated modules that add detectors (see below) |
| `TRUST_PROXY` | Express `trust proxy` setting. Set it to the number of proxies in front (such as `1`) or their addresses when you run behind a proxy or CDN, or every request appears to come from the proxy's IP. Leave it unset when clients connect directly. `true` trusts every hop and lets anyone fake their IP, so in production the server refuses it unless `TRUST_PROXY_ALLOW_ALL=true`. The server logs a warning when the setting doesn't fit the traffic it sees |

**Plug-in detectors.** A module named in `BOT_GATE_PLUGINS` exports a detector (`{ name, inspect(ctx) }`), an array of them, or `createDetectors()`. Each detector sees every request the built-in checks let through, with the method, path, IP, User-Agent, headers, the agent if one signed, and the built-in decision. It returns `{ verdict: 'block', reason }` to refuse the request or `{ verdict: 'pass' }`. Detectors can only block, never let through something the built-in checks refused, so a faulty plug-in can't weaken the gate. The library's `checks` option works the same way.

**What it doesn't catch.** A scraper that sends a normal browser User-Agent passes the gate. Catching those needs behavioural detection, which is what the plug-in point is for.

## Gate your own site

The verify library has a gate you put in front of your routes. It is separate from the server's own [bot gate](#bot-gate).

```js
// Node and Express
const { createGate } = require('agent-sealgate-verify/gate');
const gate = createGate({
  origin: 'https://shop.example',
  apiUrl: 'https://your-sealgate.example',
  report: { key: process.env.SEALGATE_SITE_KEY }, // optional: the dashboard's Sites page
});
app.use('/api', gate.express());
```

```js
// Edge code (Vercel, Cloudflare and others)
import { createEdgeGate } from 'agent-sealgate-verify/edge';
const gate = createEdgeGate({ origin: 'https://shop.example', apiUrl: 'https://your-sealgate.example' });

const decision = await gate.check(request);
context.waitUntil(decision.pending);
if (!decision.allow) return new Response(decision.reason, { status: 403 });
```

| Option | Meaning |
| --- | --- |
| `mode` | `watch` (default) lets everything through and records what it would refuse. `enforce` refuses |
| `requireAgent` | Also refuse requests with no agent signature. Use it only on routes meant for agents |
| `allowedDomains` | Signed agents must have proved one of these domains. Unsigned requests still pass without `requireAgent` |
| `cacheSeconds` | How long an agent's record is reused (default 60). A revoked agent can get through for that long |

- It judges agents that sign. It does **not** recognise unsigned bots.
- Start in `watch`, read what it would refuse, then switch to `enforce`.
- Replays are caught per instance unless you pass a shared `nonceStore`.
- For signed requests with a body, the Express gate needs the raw bytes in `req.rawBody`.
- Reports cover signed requests and refusals only, without query strings. They go to the server's rate limit per IP address, so a busy edge site may lose some.
- The library is not published to npm: install it from your clone.

## Dashboard

Open `/dashboard` on your server and sign in with your Agent Sealgate email and password. It works on a phone, needs no build step and loads nothing from other sites.

- **Overview:** which agents are in good standing, which are being refused or are about to be, and what the gate did lately.
- **Sites:** add a site to get its report key, and see which agents its gate let in or refused.
- **Agents:** each agent's seal, sealed files, keys and when it last passed. You can give an agent a new key, stop an old key or revoke the agent. A new key is made in your browser; its private half is shown once and never sent.
- **Gate:** what was let through or refused, and why.
- **Activity:** your account's audit entries, plus failed sign-ins on your email.
- **Account:** replace your API key, sign out here or everywhere.

Each agent's seal is drawn from its seal hash, so a reseal changes the picture. That is a memory aid; the hash is what gets checked.

**Seeing the whole gate log.** Anyone who can register an account on your server could sign in, so by default an account sees gate decisions about its own agents only. To see every decision, put your account ID (shown on the Account page) in `DASHBOARD_OPERATOR_IDS` and restart.

**What the gate log keeps.** Refusals, signed agents, known bots and allow-listed addresses, with the path, IP address and User-Agent. It never keeps ordinary browser visits or query strings. The same request within an hour is one row with a count, a flood is folded into one row, and rows are deleted after `GATE_LOG_DAYS` (30 by default, `0` keeps nothing). Checks made through `POST /api/agents/verify` are kept too. A site that checks agents by itself with pinned records doesn't report back, so those checks don't show.

| Variable | What it does |
| --- | --- |
| `DASHBOARD_OPERATOR_IDS` | Comma-separated account IDs that may see every gate decision |
| `GATE_LOG_DAYS` | Days to keep gate decisions. Default 30, `0` turns the log off |

After updating from a version without the dashboard, run `npm run db:setup` once: it adds two tables, `DashboardSession` and `GateEvent`, and changes no existing ones.

## API overview

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /api/generate` | API key | Generate an artifact with an LLM |
| `POST /api/review` | API key | Run the scan pipeline |
| `POST /api/mint` | API key | Sign a reviewed artifact |
| `POST /api/studio/generate` | API key | Generate, review and mint in one step |
| `GET /api/verify/:id` | none | Look up an artifact and recompute its signature |
| `GET /api/keys` | none | The server's signing key IDs: current, older keys still trusted, and revoked |
| `GET /api/studio/revoked/:id` | none | Revocation check |
| `POST /api/studio/revoke/:id` | API key (owner) or admin secret | Revoke an artifact |
| `POST /api/agents` | API key | Register an agent (key, owner, sealed files, proof) |
| `GET /api/agents` | API key | Your agents |
| `GET /api/agents/:id` | none | An agent's public record: owner, key, seal, status, sealed files |
| `GET /api/agents/:id/directory` | none | The agent's key directory (JWKS), for Web Bot Auth |
| `PUT /api/agents/:id/seal` | API key + agent key proof | Change the files an agent is sealed to |
| `POST`, `DELETE /api/agents/:id/domain` | API key (owner) | Show or remove a domain proved by DNS |
| `POST /api/agents/:id/revoke` | API key (owner) or admin secret | Revoke an agent for good |
| `POST /api/agents/:id/keys` | API key + new key's proof | Rotate an agent's key, with an overlap for the old one |
| `POST /api/agents/:id/keys/:keyid/revoke` | API key (owner) or admin secret | Revoke one old agent key |
| `GET /api/agents/revoked` | none | Revoked agents and agent keys |
| `POST /api/auth/rotate-key` | JWT | Replace your API key (shown once) |
| `POST /api/agents/verify` | none | Check a signed request for another service |
| `GET /api/agents/whoami` | agent signature | Echo the signing agent |

## Configuration

See `.env.example` for every variable; only `DATABASE_URL` and `SIGNING_KEY_SEED` are needed. There are no paid plans: every user gets the same features, and `DAILY_OPERATION_LIMIT` (default 100, `0` to turn off) caps how many Generate, Review and Mint calls each user can make per day, which keeps LLM costs in check. Public endpoints allow `PUBLIC_RATE_LIMIT` requests per minute per IP address (default 120), and sign-up, login and password reset allow `AUTH_RATE_LIMIT` (default 10); `0` turns either off. If you run more than one server, set `REDIS_URL` so they share rate-limit counters and the agent replay store; with `MULTI_INSTANCE=true` or `WEB_CONCURRENCY` above 1 and no Redis, the server refuses to start. Each LLM provider uses one model, set with `ANTHROPIC_MODEL`, `OPENAI_MODEL`, `GOOGLE_MODEL` or `MISTRAL_MODEL`.

## Security

Please report security problems privately, using [Report a vulnerability](https://github.com/Billy76b/agent-sealgate/security/advisories/new), rather than in a public issue. See [THREAT_MODEL.md](THREAT_MODEL.md) for known limits.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
