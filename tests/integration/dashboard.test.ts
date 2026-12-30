/**
 * The dashboard's API: signing in, who may call it, what one account can see of
 * another, the changes it can make, and the gate log it shows.
 */
import request, { Test } from 'supertest';
import app from '../../src/app';
import { prisma } from '../../src/config/database';
import { resetConfirmLimiter } from '../../src/middleware/dashboardGuard';
import { resetBotGate } from '../../src/middleware/botGate';
import { SESSION_IDLE_MS } from '../../src/services/dashboardSession.service';
import { passwordResetService } from '../../src/services/passwordReset.service';
import { cleanupDatabase, closeTestConnections, createTestUser } from '../helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const lib = require('../../packages/agent-sealgate-verify/agent');

const PASSWORD = 'TestPass123!';
const HOST = 'gate.test';
const BASE = `http://${HOST}`;
const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36';
const API = '/api/dashboard';
const DAY = 86_400_000;

type User = Awaited<ReturnType<typeof createTestUser>>;

/** As the dashboard's own page sends it */
const own = (t: Test, cookie?: string) => {
  t.set('Host', HOST).set('Sec-Fetch-Site', 'same-origin').set('User-Agent', BROWSER);
  return cookie ? t.set('Cookie', cookie) : t;
};
const get = (path: string, cookie?: string) => own(request(app).get(API + path), cookie);
const post = (path: string, cookie: string | undefined, body: object = {}) =>
  own(request(app).post(API + path), cookie).send(body);
const del = (path: string, cookie?: string) =>
  own(request(app).delete(API + path), cookie).send({});

async function signIn(user: User): Promise<string> {
  const res = await post('/session', undefined, { email: user.email, password: PASSWORD }).expect(
    200
  );
  return (res.headers['set-cookie'] as unknown as string[])
    .find((c) => c.startsWith('sealgate_dashboard=') && !c.startsWith('sealgate_dashboard=;'))!
    .split(';')[0];
}

async function makeAgent(user: User, name = 'deploy-bot') {
  const review = await request(app)
    .post('/api/review')
    .set('X-API-Key', user.apiKey)
    .send({
      type: 'SLASH_COMMAND',
      platform: 'CLAUDE_CODE',
      code: JSON.stringify({ name: 'deploy', description: 'Run the tests', prompt: `Run ${name}` }),
    })
    .expect(200);
  const mint = await request(app)
    .post('/api/mint')
    .set('X-API-Key', user.apiKey)
    .send({ reviewId: review.body.data.reviewId })
    .expect(200);
  const files = [{ artifactId: mint.body.data.artifact.id, content: mint.body.data.manifest.code }];
  const keys = lib.generateAgentKeys();
  const { sealHash } = lib.computeSeal(files);
  const details = { publicKey: keys.publicKey, owner: 'Acme Ops', name, sealHash };
  const res = await request(app)
    .post('/api/agents')
    .set('X-API-Key', user.apiKey)
    .send({
      ...details,
      artifactIds: [files[0].artifactId],
      proof: lib.signRegistration(details, keys.privateKey),
    })
    .expect(201);
  const id = res.body.data.id as string;
  const sign = (url: string, extra = {}) =>
    lib.signRequest(
      { method: 'GET', url },
      { agentId: id, privateKey: keys.privateKey, apiUrl: BASE, sealFiles: files, ...extra }
    );
  return { id, keys, sealHash, files, sign };
}

/** A new key and its proof, as the dashboard page makes them */
function newKey(agent: { id: string; sealHash: string }) {
  const next = lib.generateAgentKeys();
  return {
    next,
    body: {
      publicKey: next.publicKey,
      proof: lib.signRotation(agent.id, next.publicKey, agent.sealHash, next.privateKey),
    },
  };
}

describe('Dashboard API', () => {
  beforeEach(async () => {
    await cleanupDatabase();
    await prisma.gateEvent.deleteMany();
    resetConfirmLimiter();
    delete process.env.DASHBOARD_OPERATOR_IDS;
    process.env.GATE_LOG_DAYS = '30';
  });

  afterEach(() => {
    process.env.BOT_GATE_MODE = 'off';
  });

  afterAll(async () => {
    process.env.GATE_LOG_DAYS = '0';
    await cleanupDatabase();
    await prisma.gateEvent.deleteMany();
    await closeTestConnections();
  });

  describe('signing in', () => {
    it('sets an httpOnly, same-site cookie and keeps the token out of the reply', async () => {
      const user = await createTestUser();
      const res = await post('/session', undefined, { email: user.email, password: PASSWORD });
      expect(res.status).toBe(200);
      const cookie = (res.headers['set-cookie'] as unknown as string[]).at(-1)!;
      expect(cookie).toMatch(/HttpOnly/);
      expect(cookie).toMatch(/SameSite=Strict/);
      const token = cookie.split(';')[0].split('=')[1];
      expect(token).toHaveLength(43);
      expect(JSON.stringify(res.body)).not.toContain(token);
      expect(JSON.stringify(res.body)).not.toMatch(/passwordHash|apiKeyHash/);
      expect(res.headers['cache-control']).toBe('no-store');
      const row = await prisma.dashboardSession.findFirstOrThrow();
      expect(row.tokenHash).not.toContain(token);

      const me = await get('/session', cookie.split(';')[0]).expect(200);
      expect(me.body.data).toMatchObject({ user: { email: user.email }, operator: false });
    });

    it('uses a Secure __Host- cookie in production', async () => {
      const user = await createTestUser();
      process.env.NODE_ENV = 'production';
      try {
        const res = await post('/session', undefined, {
          email: user.email,
          password: PASSWORD,
        }).set('X-Forwarded-Proto', 'https');
        const cookie = (res.headers['set-cookie'] as unknown as string[]).at(-1)!;
        expect(cookie).toMatch(/^__Host-sealgate_dashboard=/);
        expect(cookie).toMatch(/Secure/);
        expect(cookie).toMatch(/Path=\//);
        expect(cookie).not.toMatch(/Domain/);
      } finally {
        process.env.NODE_ENV = 'test';
      }
    });

    it('answers the same for a wrong password and an unknown email, and logs the failure', async () => {
      const user = await createTestUser();
      const a = await post('/session', undefined, { email: user.email, password: 'nope' });
      const b = await post('/session', undefined, {
        email: 'nobody@example.com',
        password: 'nope',
      });
      expect([a.status, b.status]).toEqual([401, 401]);
      expect(a.body).toEqual(b.body);
      expect(a.headers['set-cookie']).toBeUndefined();

      const { body } = await get('/activity', await signIn(user)).expect(200);
      expect(body.data.entries.map((e: { action: string }) => e.action)).toEqual([
        'USER_LOGIN',
        'USER_LOGIN_FAILED',
      ]);
    });

    it('ends a session on sign-out, after an hour without use, and at its end time', async () => {
      const user = await createTestUser();
      const cookie = await signIn(user);
      await del('/session', cookie).expect(200);
      await get('/session', cookie).expect(401);

      const idle = await signIn(user);
      await prisma.dashboardSession.updateMany({
        data: { lastSeenAt: new Date(Date.now() - SESSION_IDLE_MS - 1000) },
      });
      await get('/session', idle).expect(401);
      expect(await prisma.dashboardSession.count()).toBe(0);

      const old = await signIn(user);
      await prisma.dashboardSession.updateMany({
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      await get('/session', old).expect(401);
    });

    it('keeps an active session alive by noting its use', async () => {
      const cookie = await signIn(await createTestUser());
      const past = new Date(Date.now() - 10 * 60_000);
      await prisma.dashboardSession.updateMany({ data: { lastSeenAt: past } });
      await get('/session', cookie).expect(200);
      const row = await prisma.dashboardSession.findFirstOrThrow();
      expect(row.lastSeenAt.getTime()).toBeGreaterThan(past.getTime());
    });

    it('replaces the session this browser had, so an old token stops working', async () => {
      const user = await createTestUser();
      const first = await signIn(user);
      await post('/session', first, { email: user.email, password: PASSWORD }).expect(200);
      await get('/session', first).expect(401);
    });

    it('signs out every browser at once, and a password reset does too', async () => {
      const user = await createTestUser();
      const [a, b] = [await signIn(user), await signIn(user)];
      await del('/sessions', a).expect(200);
      await get('/session', b).expect(401);

      const c = await signIn(user);
      const reset = await passwordResetService.createResetToken(user.email);
      await passwordResetService.resetPassword(reset!.token, 'NewPass456!');
      await get('/session', c).expect(401);
    });

    it('refuses made-up and malformed tokens', async () => {
      await get('/session').expect(401);
      await get('/session', `sealgate_dashboard=${'A'.repeat(43)}`).expect(401);
      await get('/session', "sealgate_dashboard=' OR 1=1").expect(401);
    });
  });

  describe('who may call it', () => {
    it('refuses other sites, including a sibling subdomain that CORS allows', async () => {
      const cookie = await signIn(await createTestUser());
      for (const site of ['same-site', 'cross-site']) {
        const res = await get('/agents', cookie)
          .set('Sec-Fetch-Site', site)
          .set('Origin', 'http://localhost:3000')
          .expect(403);
        expect(res.headers['access-control-allow-origin']).toBeUndefined();
        await post('/session', undefined, { email: 'a@b.co', password: 'x' })
          .set('Sec-Fetch-Site', site)
          .expect(403);
      }
    });

    it('accepts its own origin, which the API-wide CORS rule would turn away', async () => {
      const user = await createTestUser();
      await post('/session', undefined, { email: user.email, password: PASSWORD })
        .set('Origin', BASE)
        .expect(200);
    });

    it('falls back to Origin in browsers without Sec-Fetch-Site', async () => {
      const user = await createTestUser();
      const attempt = (origin?: string) => {
        const t = request(app).post(`${API}/session`).set('Host', HOST);
        if (origin) t.set('Origin', origin);
        return t.send({ email: user.email, password: PASSWORD });
      };
      await attempt(BASE).expect(200);
      await attempt('https://evil.example').expect(403);
      await attempt('null').expect(403);
      await attempt().expect(403);
    });

    it('takes only JSON, so an HTML form cannot post to it', async () => {
      await own(request(app).post(`${API}/session`))
        .type('form')
        .send({ email: 'a@b.co', password: 'x' })
        .expect(415);
    });

    it('needs a session: an API key or a JWT does not open it', async () => {
      const user = await createTestUser();
      await get('/agents').set('X-API-Key', user.apiKey).expect(401);
      const jwt = await request(app)
        .post('/api/auth/login/jwt')
        .send({ email: user.email, password: PASSWORD });
      await get('/agents').set('Authorization', `Bearer ${jwt.body.data.accessToken}`).expect(401);
    });

    it('serves the page with a policy that allows no inline or foreign script', async () => {
      const res = await request(app).get('/dashboard/').expect(200);
      expect(res.text).toContain('<div id="app">');
      expect(res.text).not.toMatch(/<script(?![^>]*\bsrc=)/);
      const csp = res.headers['content-security-policy'];
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("script-src 'self';");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).not.toContain('unsafe');
      await request(app).get('/dashboard').expect(301).expect('Location', '/dashboard/');
      await request(app)
        .get('/dashboard/js/app.js')
        .expect('Content-Type', /javascript/)
        .expect(200);
      await request(app).get('/dashboard/../package.json').expect(404);
    });
  });

  describe('agents', () => {
    it('lists only the account’s own agents, with their health', async () => {
      const [ann, ben] = [await createTestUser(), await createTestUser()];
      const agent = await makeAgent(ann);
      await makeAgent(ben, 'other-bot');
      const { body } = await get('/agents', await signIn(ann)).expect(200);
      expect(body.data).toHaveLength(1);
      expect(body.data[0]).toMatchObject({
        id: agent.id,
        health: 'good',
        issues: [],
        lastPassedAt: null,
        sealedFiles: [{ type: 'SLASH_COMMAND', platform: 'CLAUDE_CODE', valid: true }],
      });
      expect(body.data[0].sealedFiles[0].expiresAt).toEqual(expect.any(String));
      const none = await get('/agents', await signIn(await createTestUser())).expect(200);
      expect(none.body.data).toEqual([]);
    });

    it('warns before a sealed file expires and says when it makes the agent refused', async () => {
      const user = await createTestUser();
      await makeAgent(user);
      const cookie = await signIn(user);
      const health = async () => (await get('/agents', cookie).expect(200)).body.data[0];

      await prisma.artifactIndex.updateMany({
        data: { expiresAt: new Date(Date.now() + 5 * DAY - 1000) },
      });
      expect(await health()).toMatchObject({
        health: 'soon',
        issues: [{ message: expect.stringContaining('within 5 days') }],
      });
      await prisma.artifactIndex.updateMany({ data: { expiresAt: new Date(Date.now() - DAY) } });
      expect(await health()).toMatchObject({
        health: 'refused',
        issues: [{ message: expect.stringContaining('expired') }],
      });
      await prisma.artifactIndex.updateMany({ data: { expiresAt: null, verified: false } });
      expect(await health()).toMatchObject({
        health: 'refused',
        issues: [{ message: expect.stringContaining('revoked') }],
      });
    });

    it('revokes an agent with the password, and logs it', async () => {
      const user = await createTestUser();
      const agent = await makeAgent(user);
      const cookie = await signIn(user);
      await post(`/agents/${agent.id}/revoke`, cookie, {}).expect(403);
      await post(`/agents/${agent.id}/revoke`, cookie, { password: 'wrong' }).expect(403);
      expect((await prisma.agent.findFirstOrThrow()).status).toBe('ACTIVE');

      await post(`/agents/${agent.id}/revoke`, cookie, {
        password: PASSWORD,
        reason: 'retired',
      }).expect(200);
      const { body } = await get('/agents', cookie);
      expect(body.data[0]).toMatchObject({ health: 'revoked', revokedReason: 'retired' });
      const log = await get('/activity', cookie);
      expect(log.body.data.entries[0]).toMatchObject({
        action: 'AGENT_REVOKED',
        agentName: 'deploy-bot',
      });
    });

    it('switches an agent to a key made in the browser, then stops the old one', async () => {
      const user = await createTestUser();
      const agent = await makeAgent(user);
      const cookie = await signIn(user);
      const { next, body } = newKey(agent);
      const old = lib.jwkThumbprint(agent.keys.publicKey);

      await post(`/agents/${agent.id}/keys`, cookie, body).expect(403);
      await post(`/agents/${agent.id}/keys`, cookie, {
        ...body,
        proof: newKey(agent).body.proof,
        password: PASSWORD,
      }).expect(400);
      await post(`/agents/${agent.id}/keys`, cookie, {
        ...body,
        password: PASSWORD,
        overlapSeconds: 3600,
      }).expect(201);
      const keys = async () =>
        (await get('/agents', cookie)).body.data[0].keys.map(
          (k: { keyid: string; status: string }) => [k.keyid, k.status]
        );
      const current = lib.jwkThumbprint(next.publicKey);
      expect(await keys()).toEqual([
        [current, 'current'],
        [old, 'retiring'],
      ]);
      await post(`/agents/${agent.id}/keys/${old}/revoke`, cookie, { password: PASSWORD }).expect(
        200
      );
      expect(await keys()).toEqual([
        [current, 'current'],
        [old, 'revoked'],
      ]);
    });

    it('cannot touch another account’s agent, even with a valid password', async () => {
      const [ann, ben] = [await createTestUser(), await createTestUser()];
      const agent = await makeAgent(ann);
      const cookie = await signIn(ben);
      const keyid = lib.jwkThumbprint(agent.keys.publicKey);
      await post(`/agents/${agent.id}/revoke`, cookie, { password: PASSWORD }).expect(404);
      await post(`/agents/${agent.id}/keys`, cookie, {
        ...newKey(agent).body,
        password: PASSWORD,
      }).expect(404);
      await post(`/agents/${agent.id}/keys/${keyid}/revoke`, cookie, { password: PASSWORD }).expect(
        404
      );
      expect((await prisma.agent.findFirstOrThrow()).status).toBe('ACTIVE');
    });

    it('ignores an admin secret sent through the dashboard', async () => {
      process.env.ADMIN_SECRET = 'admin-secret';
      try {
        const agent = await makeAgent(await createTestUser());
        const cookie = await signIn(await createTestUser());
        await post(`/agents/${agent.id}/revoke`, cookie, { password: PASSWORD })
          .set('X-Admin-Secret', 'admin-secret')
          .expect(404);
      } finally {
        delete process.env.ADMIN_SECRET;
      }
    });

    it('stops password guessing through a borrowed session', async () => {
      const user = await createTestUser();
      const cookie = await signIn(user);
      for (let i = 0; i < 5; i++)
        await post('/api-key', cookie, { password: `guess${i}` }).expect(403);
      await post('/api-key', cookie, { password: PASSWORD })
        .expect(429)
        .expect('Retry-After', '60');
    });
  });

  it('replaces the API key, shows it once and stops the old one', async () => {
    const user = await createTestUser();
    const cookie = await signIn(user);
    const { body } = await post('/api-key', cookie, { password: PASSWORD }).expect(200);
    await request(app).get('/api/agents').set('X-API-Key', user.apiKey).expect(401);
    await request(app).get('/api/agents').set('X-API-Key', body.data.apiKey).expect(200);
    const me = await get('/session', cookie);
    expect(me.body.data.user.apiKeyPrefix).toBe(body.data.apiKeyPrefix);
    expect(JSON.stringify(me.body)).not.toContain(body.data.apiKey);
  });

  describe('activity', () => {
    it('shows one account’s entries to that account only, without free-form fields', async () => {
      const [ann, ben] = [await createTestUser(), await createTestUser()];
      await makeAgent(ann);
      await prisma.auditLog.create({
        data: {
          userId: ann.id,
          action: 'ARTIFACT_GENERATE_FAILED',
          resource: 'artifact',
          status: 'FAILURE',
          errorMessage: 'secret detail',
          metadata: { token: 'secret detail' },
        },
      });
      const mine = await get('/activity', await signIn(ann)).expect(200);
      expect(JSON.stringify(mine.body)).not.toContain('secret detail');
      expect(mine.body.data.entries.length).toBeGreaterThan(2);
      const theirs = await get('/activity', await signIn(ben)).expect(200);
      expect(theirs.body.data.entries.map((e: { action: string }) => e.action)).toEqual([
        'USER_LOGIN',
      ]);
    });

    it('pages through a long list', async () => {
      const user = await createTestUser();
      await prisma.auditLog.createMany({
        data: Array.from({ length: 60 }, (_, i) => ({
          userId: user.id,
          action: 'USER_LOGOUT' as const,
          resource: 'user',
          status: 'SUCCESS' as const,
          createdAt: new Date(Date.now() - i * 1000 - 60_000),
        })),
      });
      const cookie = await signIn(user);
      const first = (await get('/activity', cookie)).body.data;
      expect([first.entries.length, first.more]).toEqual([50, true]);
      const next = (await get(`/activity?after=${first.entries[49].id}`, cookie)).body.data;
      expect([next.entries.length, next.more]).toEqual([11, false]);
      await get('/activity?after=%27%3B--', cookie).expect(400);
    });
  });

  describe('gate log', () => {
    const visit = (ua: string, path = '/api/docs-x?token=secret') =>
      request(app).get(path).set('Host', HOST).set('User-Agent', ua);

    beforeEach(() => {
      resetBotGate();
      process.env.BOT_GATE_MODE = 'strict';
    });

    it('keeps refusals and agent passes, counts repeats, and skips browsers and queries', async () => {
      const user = await createTestUser();
      process.env.BOT_GATE_MODE = 'off';
      const agent = await makeAgent(user);
      process.env.BOT_GATE_MODE = 'strict';
      const cookie = await signIn(user);
      process.env.DASHBOARD_OPERATOR_IDS = `someone-else, ${user.id}`;

      await visit(BROWSER).expect(404);
      await visit('curl/8.0').expect(403);
      await visit('curl/8.0').expect(403);
      await visit('Mozilla/5.0 (compatible; GPTBot/1.2)').expect(403);
      await visit('bot', '/thing')
        .set(agent.sign(`${BASE}/thing`))
        .expect(404);

      const { body } = await get('/gate?range=24h', cookie).expect(200);
      const { entries, totals, scope, reasons, hours, server } = body.data;
      expect(scope).toBe('server');
      expect(server).toEqual({ replayStore: 'redis' });
      expect(totals).toEqual({ passed: 1, refused: 3 });
      expect(hours.at(-1)).toMatchObject({ passed: 1, refused: 3 });
      expect(reasons).toContainEqual({ passed: false, reason: 'spoofed', count: 1 });
      expect(entries).toHaveLength(3);
      expect(entries[0]).toMatchObject({
        outcome: 'PASSED',
        reason: 'agent-signature',
        agentId: agent.id,
        agentName: 'deploy-bot',
      });
      expect(entries[1]).toMatchObject({ outcome: 'REFUSED', reason: 'spoofed', bot: 'GPTBot' });
      expect(entries[2]).toMatchObject({ reason: 'unverified', count: 2, userAgent: 'curl/8.0' });
      expect(JSON.stringify(body)).not.toContain('secret');

      const refused = await get('/gate?outcome=refused', cookie).expect(200);
      expect(refused.body.data.entries).toHaveLength(2);
      const passed = await get('/gate?outcome=passed', cookie).expect(200);
      expect(passed.body.data.entries).toHaveLength(1);
      const agents = await get('/agents', cookie);
      expect(agents.body.data[0].lastPassedAt).toEqual(expect.any(String));
      await get('/gate?range=1y', cookie).expect(400);
    });

    it('shows other accounts only what happened to their own agents', async () => {
      const [ann, ben] = [await createTestUser(), await createTestUser()];
      process.env.BOT_GATE_MODE = 'off';
      const agent = await makeAgent(ann);
      process.env.BOT_GATE_MODE = 'strict';
      await visit('curl/8.0').expect(403);
      const signed = agent.sign(`${BASE}/thing`);
      await visit('bot', '/thing').set(signed).expect(404);
      // The same signed request again: a replay
      await visit('bot', '/thing').set(signed).expect(403);

      const mine = (await get('/gate', await signIn(ann))).body.data;
      expect(mine).toMatchObject({
        scope: 'own',
        server: null,
        totals: { passed: 1, refused: 0 },
      });
      const theirs = (await get('/gate', await signIn(ben))).body.data;
      expect(theirs).toMatchObject({ totals: { passed: 0, refused: 0 }, entries: [], reasons: [] });
    });

    it('records what monitor mode would have refused', async () => {
      const user = await createTestUser();
      process.env.DASHBOARD_OPERATOR_IDS = user.id;
      process.env.BOT_GATE_MODE = 'monitor';
      await visit('curl/8.0').expect(404);
      const { data } = (await get('/gate', await signIn(user))).body;
      expect(data).toMatchObject({ mode: 'monitor', totals: { refused: 1 } });
      expect(data.entries[0].outcome).toBe('WOULD_REFUSE');
    });

    it('records checks another site asks for, and ignores junk sent there', async () => {
      const user = await createTestUser();
      process.env.BOT_GATE_MODE = 'off';
      const agent = await makeAgent(user);
      const url = 'https://shop.example/orders?card=secret';
      const verify = (headers: object) =>
        request(app)
          .post('/api/agents/verify')
          .send({ method: 'GET', url, headers, expectedAuthority: new URL(url).host });
      await verify(agent.sign(url)).expect(200);
      await verify({ 'user-agent': 'x' }).expect(401);
      await verify(agent.sign(url, { sealFiles: undefined, sealHash: 'a'.repeat(64) })).expect(401);

      const { data } = (await get('/gate', await signIn(user))).body;
      expect(data.totals).toEqual({ passed: 1, refused: 1 });
      expect(data.entries[0]).toMatchObject({ source: 'VERIFY', path: 'shop.example/orders' });
      expect(JSON.stringify(data)).not.toContain('secret');
    });

    it('deletes a user’s sessions with the account', async () => {
      const user = await createTestUser();
      await signIn(user);
      await prisma.user.delete({ where: { id: user.id } });
      expect(await prisma.dashboardSession.count()).toBe(0);
    });
  });
});
