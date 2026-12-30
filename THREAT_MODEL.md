# Agent Sealgate threat model (draft)

Written from the code as it stands on December 24, 2026. Each point names where in the code it comes from, so it can be checked and updated as the code changes.

## What Agent Sealgate is protecting

- **Agent instruction files** (slash commands, sub-agents, skills, MCP configs, GPT and Gemini instructions) that an AI agent will load and follow.
- **The signing key** (`SIGNING_KEY_SEED`) that turns a reviewed file into a trusted one.
- **Users' API keys, accounts and tenant databases** on any instance that serves more than one person.
- **Agent identities**: each agent's Ed25519 key pair, the owner it is bound to, and the seal (the hashes of its instruction files) it is bound to.
- **The site behind the bot gate**, which should only serve people and bots that can prove who they are.

## Who it's defending against

1. Someone who edits a signed instruction file after it was approved, for example in a pull request or a shared repo.
2. Someone who submits a malicious file and hopes it gets signed.
3. Someone who wants to make an unsigned or self-made file look approved.
4. Someone attacking a running instance of the API (stolen API keys, abuse, data access across tenants).
5. Someone who pretends to be a registered agent, or replays one of its signed requests.
6. An agent whose instruction files were changed after it was registered, still using its old identity.
7. A scraper or bot that hides behind a known crawler's name (for example a fake Googlebot user agent) or sends no identity at all.

## What it does protect against

| Threat | How | Where |
| --- | --- | --- |
| A signed file is edited afterward | Ed25519 signature over `{v:2, artifactId, code, type, userId, timestamp}` fails if any of those change | `src/services/signature.service.ts`, `packages/agent-sealgate-verify` |
| Someone signs a file with their own key | Verifiers accept only issuer keys the user pinned; no keys means fail closed | `packages/agent-sealgate-verify`, `agent-sealgate-scan`, `agent-sealgate-action` |
| A manifest is paired with a different file | CLI and Action check `X.sealgate.json` against the file `X` beside it | `agent-sealgate-scan`, `agent-sealgate-action` |
| Obvious malicious content gets signed | Static regex rules block code execution calls, browser data access, common jailbreak phrases, XSS and SQL patterns | `src/agents/static-analysis.agent.ts` |
| A known phrase is hidden with look-alike or invisible characters | L1 strips common zero-width and invisible characters (not every Unicode one), folds look-alike letters (`normalizeForScan`) and runs every rule on both the raw and the cleaned text. Right-to-left and other bidi control characters are a HIGH finding, other invisible characters MEDIUM | `scanText` in `static-analysis.agent.ts`, `src/utils/sanitize.ts` |
| A file already flagged bad is resubmitted | SHA-256 fingerprint matched against a known-bad list | `src/agents/provenance.agent.ts` |
| A minted file is reused after a problem is found | Admin revocation marks it revoked and its fingerprint known-bad | `studio.controller.ts` revoke |
| The same review is minted twice | Review record is single-use | `src/services/mint.service.ts` |
| Admin secret guessing by timing | `timingSafeEqual` on the admin secret | `studio.controller.ts` |
| Someone pretends to be a registered agent | Every request is signed with the agent's private key in the IETF Web Bot Auth format (RFC 9421); the server looks up the public key by its RFC 8037 thumbprint and checks the signature | `src/utils/agentSignature.ts`, `src/services/agent.service.ts`, `packages/agent-sealgate-verify/agent.js` |
| An agent's instruction files change but it keeps its ID | The agent ID is bound to the seal hash of its files; every signed request covers an `agent-seal` header, and it must match the registered seal. A changed or revoked file fails the check until the owner reseals | `agent.service.ts` `verifyRequest`, `reseal` |
| A signed request is captured and sent again | Signatures last 300 seconds at most and carry a single-use nonce, kept in Redis when `REDIS_URL` is set and in memory otherwise. The server refuses to start in a multi-server setup (`MULTI_INSTANCE=true`, `WEB_CONCURRENCY` above 1) without Redis, and warns in production without it | `MemoryNonceStore`, `agent.service.ts`, `src/config/deploymentCheck.ts` |
| A signed request's body or URL is changed in transit | Method, host, path, query and a `content-digest` of the body are all signed. Pinned verifiers that set `revocationUrl` also refuse revoked or expired sealed files and resealed agents. The signature only protects the host if the verifier checks it: the server builds it from `PUBLIC_URL`, `POST /api/agents/verify` requires `expectedAuthority`, and library users must set it | `buildSignatureBase`, `contentDigestMatches`, `authorityMatches` |
| Anyone with an account seals a bad file on a shared server | Verifiers list the userIds they accept (`trustedUsers`); without the list, any account's seal passes | library, CLI, Action |
| An agent key is lost or stolen | The owner rotates to a new key (proved by the new key) with no overlap, or revokes the old key or the whole agent; every later request signed with it fails. Sites using pinned records refuse it within `revocationTtlSeconds` (60 by default) when `revocationUrl` is set, and fail closed if the list never loaded | `POST /api/agents/:id/keys`, `POST /api/agents/:id/keys/:keyid/revoke`, `POST /api/agents/:id/revoke`, `GET /api/agents/revoked` |
| An agent key is copied from a file on disk | `loadPrivateKey` reads the key from the macOS Keychain or the Linux Secret Service, and refuses a key file that other users can read | `packages/agent-sealgate-verify/agent.js` |
| The server's signing key leaks | Every key has a key ID (RFC 7638 thumbprint) in mint replies, manifests and `GET /api/keys`. A key listed in `SEALGATE_REVOKED_KEYS` is refused by the server and every verifier, even if also trusted. Old keys stay trusted through `SEALGATE_TRUSTED_KEYS` during a planned rotation. The seed can come from a locked-down file (`SIGNING_KEY_SEED_FILE`) instead of the environment | `src/services/signature.service.ts`, `src/routes/keys.routes.ts`, `packages/agent-sealgate-verify/index.js` |
| A database leak exposes API keys | Keys are stored only as a SHA-256 hash (an HMAC when `API_KEY_PEPPER` is set) plus a short prefix, and shown once at sign-up or rotation | `src/services/apiKey.service.ts`, `user.service.ts` |
| A forged or edited database row makes the public verify page say "verified" | `GET /api/verify/:id` and the studio verify and badge routes recompute the signature from the stored code and the pinned keys, and report invalid if it fails | `verify.controller.ts`, `studio.controller.ts` |
| Someone registers a key they don't hold | Registration needs a proof signed by that key over the owner, name and seal | `agent.service.ts` `register` |
| A bot claims to be Googlebot, Bingbot, GPTBot and so on | The bot gate checks the IP against that bot's published ranges, or reverse and forward DNS; a match on name without a match on address is blocked as spoofed | `src/services/botGate.service.ts` |
| A script or scraper with no identity | In strict mode (the default) any automated client without a valid agent signature, an API key or a verified crawler match gets 403 | `src/middleware/botGate.ts` |
| Floods and guessing on the open endpoints | Per-IP limits on the public check endpoints (`PUBLIC_RATE_LIMIT`, 120 a minute by default) and on sign-up, login and password reset (`AUTH_RATE_LIMIT`, 10 a minute) | `ipRateLimit` in `src/middleware/rateLimit.ts` |
| A client fakes its IP with `X-Forwarded-For` | `TRUST_PROXY=true` is refused in production unless `TRUST_PROXY_ALLOW_ALL=true`; the server warns when it sees forwarded headers that don't fit its setting | `src/config/deploymentCheck.ts`, `src/app.ts` |
| Basic web attacks on the API | helmet headers, HTTPS redirect, CORS, 1 MB body limit, rate limiting, input validation | `src/app.ts`, middleware |
| A dashboard session is stolen or forged | The session is a random token in an `httpOnly`, `SameSite=Strict`, `__Host-` cookie; the database keeps only its hash. It ends after 12 hours, after an hour without use, on sign-out and on a password reset | `src/services/dashboardSession.service.ts` |
| Another site, or a sibling subdomain, uses a signed-in browser to call the dashboard | Every dashboard call must come from the dashboard's own origin (`Sec-Fetch-Site`, or `Origin` in older browsers) and changes must be JSON. The dashboard is left out of CORS, so `CORS_ORIGIN` never opens it | `sameOriginOnly` in `src/middleware/dashboardGuard.ts` |
| An unlocked phone is used to revoke an agent or take a key | Revoking, key changes and API key replacement ask for the password again, five tries a minute | `confirmPassword` in `src/middleware/dashboardGuard.ts` |
| A hostile agent name, path or User-Agent runs as code in the dashboard | Pages build text nodes and never parse HTML. The page's Content Security Policy allows only this server's own script files and turns on Trusted Types with no policy, so browsers that support it refuse text-to-HTML outright | `dashboard/js/dom.js`, `src/routes/dashboard.routes.ts`, `tests/ui` |
| One account reads another's agents or the server's visitor log | Every query is limited to the signed-in account. The whole gate log is only for account IDs in `DASHBOARD_OPERATOR_IDS` (IDs, because anyone can register an unused email) | `src/services/dashboard.service.ts` |
| A flood of bots fills the database through the gate log | Repeats share a row, each process adds at most 250 rows an hour and 120 writes a minute, and old rows are deleted | `src/services/gateLog.service.ts` |

## What it does not protect against (today)

These are the honest limits. Several are fixable and are listed as to-dos below.

1. **Fixed: self-signed manifests.** Verifiers now accept only pinned issuer keys. The remaining risk is a user pinning the wrong key, so publish the real key somewhere you control.
2. **Fixed for new files: the artifact ID is signed** (signature version 2), and every signing key has a key ID. Version 1 manifests are rejected unless the verifier turns legacy support on.
3. **Revocation is only as good as your server's address.** There is no central Agent Sealgate service: verifiers ask your own server. With no API URL set, the library, CLI and Action check the signature and skip revocation with a warning. With a URL set, the library, CLI and Action fail if they can't get an answer (the CLI's `--lenient-revocation` and the Action's `fail-on-revocation-error: false` turn that off). The CLI allows plain `http://` only for `localhost`, so a network attacker can't fake a "not revoked" answer or read an API key on the way.
4. **Pattern scanning can still be dodged.** L1 is regex matching. It now strips invisible characters and folds look-alike letters before matching, so those tricks no longer hide a known phrase. Rewording a jailbreak, splitting a keyword across lines, or encoding it (base64, another language) still gets past it. The LLM layers run only when LLM review is turned on, and LLM judges can themselves be talked around.
5. **"Reviewed" is not "safe".** Files with warnings can still be minted. Outside scanners and the provenance HMAC are skipped without a word when their API keys aren't set.
6. **One signing key at a time, held by the server.** If the server or its seed leaks, an attacker can mint anything until you revoke the key. Revocation and rotation are manual (`SEALGATE_REVOKED_KEYS`, `SEALGATE_TRUSTED_KEYS`) and reach a verifier only once its settings are updated; there is no hardware key or signing service support yet. Files signed with a revoked key must be re-minted.
7. **Fixed: the public verify page recomputes the signature.** It still trusts the server's own database for which code belongs to an ID, so for real assurance check the file you actually hold with the verifier library, CLI or Action.
8. **Known-bad lists are per tenant when Neon is on.** In the default setup every user shares one tenant database, so a revoked file's fingerprint is known-bad for everyone. With a Neon branch per user, a file revoked in one user's database isn't blocked for another.
9. **Fixed: API keys are stored as a hash.** Without `API_KEY_PEPPER`, the hash is plain SHA-256; keys are long and random, so that is hard to reverse, but the pepper adds a second secret kept outside the database. Keys made before this change can't be read back and must be rotated.
10. **What the agent does at run time is out of scope.** A signature says a file hasn't changed and passed review. It says nothing about what the agent does with tools, web pages or other untrusted input once it is running.

11. **The bot gate only catches clients that look automated.** A scraper that sends a normal browser user agent from a home IP is treated as a person. The gate is a filter, not proof that a visitor is human. The `bot` pattern can also catch a few odd devices whose names contain the word.
12. **Crawler IP lists can lag behind the vendors.** Every bot in `config/bots/known-bots.json` points at its vendor's own published list, and each address was checked against the vendor's docs on Dec 18, 2026. In production the server downloads every list at start and daily and keeps the old list if a download fails, so a list is at most a day old while the vendor's site is up. Until the first download, only the bundled copies are in place, and Google's, DuckDuckGo's and Amazon's long lists are not bundled. The bundled copies were read through a fetch tool that summarizes pages, so the first download is the one to trust. OpenAI's ChatGPT-User list could not be read when this was built.
13. **The agent's private key is the identity.** Anyone who copies it from the agent's host can sign as that agent until the owner rotates or revokes it. Rotation is something the owner runs (`POST /api/agents/:id/keys`); nothing rotates keys on a timer. The OS key store helps only on macOS and Linux desktops, and a process running as the same user can still ask the key store for the key.
14. **Fully offline checks don't see revocations.** With pinned records and no `revocationUrl`, the library can't know an agent or key was revoked since. With `revocationUrl`, it can be up to `revocationTtlSeconds` behind, and if the list later can't be fetched it keeps using the last list it had.
15. **The in-memory nonce store works for one server only.** The server now refuses to start without Redis when it is told it runs as several instances, but it can't detect every setup (for example separate machines behind a load balancer with no `MULTI_INSTANCE` set). There, a request could be replayed once against each server inside the 5-minute window.
16. **`TRUST_PROXY` still has to match the setup.** Behind a proxy without it, every visitor shares the proxy's IP. With a hop count that is too high, a client can still fake its IP in `X-Forwarded-For` and pass the crawler IP check. The server refuses `true` in production and logs a warning when the traffic looks wrong, but it can't know your network.
17. **Rate limits are per IP address.** They slow one client down but not a spread-out flood from many addresses; put a CDN or firewall in front for that. Without Redis each server counts on its own.
18. **Plug-in detectors are trusted code.** They run inside the server. They can only block a request, never let one through, but a faulty one can block everyone.
19. **The gate log is a record of claims, and not a complete one.** A refused request that names an agent only claims to be it, and the dashboard says so. Floods are folded together, a process that stops may lose the last few counts, and sites that check agents with pinned records don't report back.
20. **The dashboard has a password and no second factor.** Someone who knows the password can sign in and make every change. Failed sign-ins show under Activity. The IP addresses shown there come from `X-Forwarded-For`, which a client can fake when no proxy in front replaces it.

Limits of sealed Markdown and text files:

- One seal covers one file. Files it imports or links to, and the rest of a skill folder, need their own seals.
- An old sealed version of a file passes until you revoke it.
- Anyone who can edit your CI workflow can turn the checks off.
- The 90-day expiry is applied by the server only; offline signature checks don't apply it.
- Without `require-agent-files`, deleting a seal file means nothing checks that file.

## If the signing key leaks

Whoever holds the key can make seals that pass offline checks, under any userId, so trusted-user lists don't help. Online checks refuse an ID the server never issued. Recovery is in [KEY-ROTATION.md](KEY-ROTATION.md): make a new key, revoke the old one on the server **and in every verifier's settings**, then seal the files again. Verifiers don't pick up revocations from the server by themselves.

## Assumptions

- The signing seed is generated randomly, kept in a secret store, and never committed.
- Verifiers get Agent Sealgate's real public key from somewhere other than the manifest (required now that keys are pinned).
- Whoever runs an instance serves it over HTTPS with production settings.
- Each agent's private key stays on the agent's own host and is never sent to the server; only the public key is registered.
- Sites that check agent requests fetch the agent's key from a directory URL they trust, or from a record they pinned.
- Anyone who can register can call the LLM-backed endpoints, so the daily operation limit (`DAILY_OPERATION_LIMIT`) is the main guard on LLM spend. Keep it on for any instance open to the public.

## To-do list, in order of impact

1. ~~Pin the public key in the verifiers.~~ Done.
2. ~~Sign the artifact ID and add a key ID.~~ Done.
3. ~~Strict mode for revocation checks.~~ Done.
4. ~~Wire the larger rule set into the pipeline, or delete it.~~ Deleted; the useful patterns were added to L1. ~~Run `normalizeForScan` before L1.~~ Done.
5. ~~Hash API keys at rest.~~ Done.
6. ~~Make the public verify endpoint actually verify.~~ Done. (~~Fix the studio routes so they work without a logged-in tenant~~: done.)
7. Global (not per-tenant) revocation list.
8. ~~Remove the seed printout in development mode.~~ Done.
9. ~~Rate-limit the public check endpoints.~~ Done, per IP.
10. ~~Agent key rotation with an overlap window for the old key.~~ Done (owner-run). Next: a helper that rotates on a schedule, and Windows key store support.
11. Confirm OpenAI's ChatGPT-User list loads on the first download, and add any new crawler a vendor publishes.
12. Signing-key revocation that verifiers pick up from the server (today each verifier's settings must be updated by hand), and support for keeping the signing key in a hardware module or cloud key service.
