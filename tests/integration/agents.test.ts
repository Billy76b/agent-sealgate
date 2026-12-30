/**
 * End-to-end agent identity: register an agent bound to sealed instruction
 * files, sign requests with the published library, verify them on the
 * server and with the library against this local server, change the seal,
 * revoke. Then the bot gate in strict mode in front of the whole app.
 */
import http from 'http';
import { AddressInfo } from 'net';
import request from 'supertest';
import app from '../../src/app';
import { prisma } from '../../src/config/database';
import { resetBotGate } from '../../src/middleware/botGate';
import { contentHash } from '../../src/utils/agentSignature';
import { cleanupDatabase, closeTestConnections, createTestUser } from '../helpers';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const lib = require('../../packages/agent-sealgate-verify/agent');

const ADMIN = 'test-admin-secret';
const HOST = 'agents.test';
const BASE = `http://${HOST}`;
const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36';

function instructions(text: string) {
  return JSON.stringify({ name: 'deploy', description: 'Run the tests', prompt: text });
}

async function mint(apiKey: string, text = 'Run npm test') {
  const review = await request(app)
    .post('/api/review')
    .set('X-API-Key', apiKey)
    .send({ type: 'SLASH_COMMAND', platform: 'CLAUDE_CODE', code: instructions(text) })
    .expect(200);
  const res = await request(app)
    .post('/api/mint')
    .set('X-API-Key', apiKey)
    .send({ reviewId: review.body.data.reviewId })
    .expect(200);
  return {
    id: res.body.data.artifact.id as string,
    code: res.body.data.manifest.code as string,
    manifest: res.body.data.manifest,
  };
}

interface Registered {
  apiKey: string;
  keys: { publicKey: string; privateKey: string };
  agent: {
    id: string;
    sealHash: string;
    keyid: string;
    status: string;
    sealedFiles: { artifactId: string; valid: boolean }[];
  };
  files: { artifactId: string; content: string }[];
}

async function registerAgent(opts: { owner?: string; name?: string } = {}): Promise<Registered> {
  const user = await createTestUser();
  const art = await mint(user.apiKey);
  const keys = lib.generateAgentKeys();
  const files = [{ artifactId: art.id, content: art.code }];
  const { sealHash } = lib.computeSeal(files);
  const details = {
    publicKey: keys.publicKey,
    owner: opts.owner ?? 'Acme Ops',
    name: opts.name ?? 'deploy-bot',
    sealHash,
  };
  const res = await request(app)
    .post('/api/agents')
    .set('X-API-Key', user.apiKey)
    .send({
      ...details,
      artifactIds: [art.id],
      proof: lib.signRegistration(details, keys.privateKey),
    })
    .expect(201);
  return { apiKey: user.apiKey, keys, agent: res.body.data, files };
}

function signFor(
  r: Registered,
  req: { method: string; url: string; body?: string },
  extra: Record<string, unknown> = {}
) {
  return lib.signRequest(req, {
    agentId: r.agent.id,
    privateKey: r.keys.privateKey,
    apiUrl: BASE,
    sealFiles: r.files,
    ...extra,
  });
}

describe('Agent identity', () => {
  beforeAll(() => {
    process.env.ADMIN_SECRET = ADMIN;
  });

  beforeEach(async () => {
    await cleanupDatabase();
  });

  afterAll(async () => {
    delete process.env.ADMIN_SECRET;
    await cleanupDatabase();
    await closeTestConnections();
  });

  it('records the content hash of a minted file', async () => {
    const user = await createTestUser();
    const art = await mint(user.apiKey);
    expect(art.manifest.contentHash).toBe(contentHash(art.code));
    const row = await prisma.artifactIndex.findUniqueOrThrow({ where: { id: art.id } });
    expect(row.contentHash).toBe(contentHash(art.code));
  });

  describe('registration', () => {
    it('registers an agent bound to its key, owner and seal, and logs it', async () => {
      const r = await registerAgent();
      expect(r.agent.id).toMatch(/^agt_[0-9a-f]{24}$/);
      expect(r.agent).toMatchObject({
        name: 'deploy-bot',
        owner: 'Acme Ops',
        publicKey: r.keys.publicKey,
        keyid: lib.jwkThumbprint(r.keys.publicKey),
        sealHash: lib.computeSeal(r.files).sealHash,
        status: 'ACTIVE',
        revokedAt: null,
      });
      expect(r.agent.sealedFiles).toEqual([
        {
          artifactId: r.files[0].artifactId,
          contentHash: contentHash(r.files[0].content),
          valid: true,
          expiresAt: expect.any(String),
        },
      ]);
      const audit = await prisma.auditLog.findFirst({ where: { action: 'AGENT_REGISTERED' } });
      expect(audit).not.toBeNull();

      const list = await request(app).get('/api/agents').set('X-API-Key', r.apiKey).expect(200);
      expect(list.body.data.map((a: { id: string }) => a.id)).toEqual([r.agent.id]);

      const pub = await request(app).get(`/api/agents/${r.agent.id}`).expect(200);
      expect(pub.body.data.id).toBe(r.agent.id);
      expect(JSON.stringify(pub.body.data)).not.toMatch(/@example\.com|userId/);
      await request(app).get('/api/agents/agt_000000000000000000000000').expect(404);

      const dir = await request(app).get(`/api/agents/${r.agent.id}/directory`).expect(200);
      expect(dir.headers['content-type']).toMatch(
        /application\/http-message-signatures-directory\+json/
      );
      expect(JSON.parse(dir.text).keys[0]).toMatchObject({
        kty: 'OKP',
        crv: 'Ed25519',
        kid: r.agent.keyid,
      });
      await request(app).get('/api/agents/agt_000000000000000000000000/directory').expect(404);
    });

    it('needs an API key', async () => {
      await request(app).post('/api/agents').send({}).expect(401);
      await request(app).get('/api/agents').expect(401);
    });

    it('validates the input and the proof', async () => {
      const user = await createTestUser();
      const art = await mint(user.apiKey);
      const keys = lib.generateAgentKeys();
      const { sealHash } = lib.computeSeal([{ artifactId: art.id, content: art.code }]);
      const good = {
        name: 'bot',
        owner: 'Owner',
        publicKey: keys.publicKey,
        artifactIds: [art.id],
      };
      const proof = lib.signRegistration({ ...good, sealHash }, keys.privateKey);
      const post = (body: object) =>
        request(app).post('/api/agents').set('X-API-Key', user.apiKey).send(body);

      expect((await post({ ...good, name: '', proof })).status).toBe(400);
      expect((await post({ ...good, owner: 'x'.repeat(101), proof })).status).toBe(400);
      expect((await post({ ...good, owner: 'bad\u0007owner', proof })).status).toBe(400);
      expect((await post({ ...good, publicKey: 'short', proof })).status).toBe(400);
      expect((await post({ ...good, artifactIds: [], proof })).status).toBe(400);
      expect((await post({ ...good, artifactIds: 'x', proof })).status).toBe(400);
      expect(
        (await post({ ...good, artifactIds: Array.from({ length: 51 }, (_, i) => `a${i}`), proof }))
          .status
      ).toBe(400);
      expect((await post({ ...good, artifactIds: [5], proof })).status).toBe(400);
      expect((await post({ ...good, artifactIds: [art.id, art.id], proof })).status).toBe(400);
      expect((await post({ ...good, artifactIds: ['art_nope'], proof })).status).toBe(404);
      expect((await post({ ...good })).status).toBe(400);
      expect((await post({ ...good, name: 'other', proof })).status).toBe(400);

      expect((await post({ ...good, proof })).status).toBe(201);
      expect((await post({ ...good, proof })).status).toBe(409);
    });

    it("refuses another user's file, a revoked file and a file without a content hash", async () => {
      const owner = await createTestUser();
      const art = await mint(owner.apiKey);
      const other = await createTestUser();
      const keys = lib.generateAgentKeys();
      const body = (ids: string[]) => {
        const { sealHash } = lib.computeSeal(
          ids.map((id) => ({ artifactId: id, content: art.code }))
        );
        const d = { name: 'bot', owner: 'O', publicKey: keys.publicKey, sealHash };
        return { ...d, artifactIds: ids, proof: lib.signRegistration(d, keys.privateKey) };
      };
      await request(app)
        .post('/api/agents')
        .set('X-API-Key', other.apiKey)
        .send(body([art.id]))
        .expect(404);

      await prisma.artifactIndex.update({ where: { id: art.id }, data: { contentHash: null } });
      const old = await request(app)
        .post('/api/agents')
        .set('X-API-Key', owner.apiKey)
        .send(body([art.id]))
        .expect(409);
      expect(old.body.error.message).toMatch(/seal it again/);

      await prisma.artifactIndex.update({
        where: { id: art.id },
        data: { contentHash: contentHash(art.code) },
      });
      await request(app)
        .post(`/api/studio/revoke/${art.id}`)
        .set('X-Admin-Secret', ADMIN)
        .expect(200);
      await request(app)
        .post('/api/agents')
        .set('X-API-Key', owner.apiKey)
        .send(body([art.id]))
        .expect(409);
    });
  });

  describe('signed requests', () => {
    it('lets a signed agent call whoami, once per nonce', async () => {
      const r = await registerAgent();
      const headers = signFor(r, { method: 'GET', url: `${BASE}/api/agents/whoami` });
      const ok = await request(app)
        .get('/api/agents/whoami')
        .set('Host', HOST)
        .set(headers)
        .expect(200);
      expect(ok.body.data).toMatchObject({ id: r.agent.id, owner: 'Acme Ops' });
      const replay = await request(app)
        .get('/api/agents/whoami')
        .set('Host', HOST)
        .set(headers)
        .expect(401);
      expect(replay.body.error.code).toBe('AGENT_SIGNATURE_INVALID');
      expect(replay.body.error.message).toMatch(/replay/);
      await request(app).get('/api/agents/whoami').set('Host', HOST).expect(401);
    });

    it('verifies on behalf of another service and catches a changed instruction file', async () => {
      const r = await registerAgent();
      const target = { method: 'POST', url: 'https://shop.example/orders?x=1', body: '{"qty":1}' };
      const verify = (headers: object, body = target.body) =>
        request(app)
          .post('/api/agents/verify')
          .send({ ...target, expectedAuthority: new URL(target.url).host, headers, body });

      const ok = await verify(signFor(r, target)).expect(200);
      expect(ok.body.data).toMatchObject({ valid: true, agent: { id: r.agent.id } });

      const changed = signFor(r, target, {
        sealFiles: [{ artifactId: r.files[0].artifactId, content: r.files[0].content + ' ' }],
      });
      const bad = await verify(changed).expect(401);
      expect(bad.body.data.error).toMatch(/instruction file changed/);

      const tampered = await verify(signFor(r, target), '{"qty":100}').expect(401);
      expect(tampered.body.data.error).toBe('Body does not match Content-Digest');

      const unknown = lib.generateAgentKeys();
      const stranger = await verify(signFor({ ...r, keys: unknown }, target)).expect(401);
      expect(stranger.body.data.error).toBe('Unknown agent key');

      const otherDir = await verify(
        signFor(r, target, { signatureAgent: `${BASE}/api/agents/agt_ffff/directory` })
      ).expect(401);
      expect(otherDir.body.data.error).toBe('Signature-Agent does not name this agent');

      // Signature made over different covered values does not verify
      const forged = signFor(r, { ...target, url: 'https://shop.example/orders?x=2' });
      const forgedRes = await verify(forged).expect(401);
      expect(forgedRes.body.data.error).toBe('Signature does not verify');

      await request(app).post('/api/agents/verify').send({ method: 'GET' }).expect(400);
      await request(app)
        .post('/api/agents/verify')
        .send({ method: 'GET', url: 'x', headers: {}, body: 5 })
        .expect(400);
    });

    it('stops recognising the agent when a sealed file is revoked', async () => {
      const r = await registerAgent();
      await request(app)
        .post(`/api/studio/revoke/${r.files[0].artifactId}`)
        .set('X-Admin-Secret', ADMIN)
        .expect(200);
      const target = { method: 'GET', url: 'https://api.example/x' };
      const res = await request(app)
        .post('/api/agents/verify')
        .send({
          ...target,
          expectedAuthority: new URL(target.url).host,
          headers: signFor(r, target),
        })
        .expect(401);
      expect(res.body.data.error).toMatch(/revoked or expired/);
      expect(res.body.data.agent.sealedFiles[0].valid).toBe(false);
    });
  });

  describe('reseal', () => {
    it('moves the agent to new sealed files with a fresh proof', async () => {
      const r = await registerAgent();
      const art2 = await mint(r.apiKey, 'Run npm run lint');
      const files = [...r.files, { artifactId: art2.id, content: art2.code }];
      const { sealHash } = lib.computeSeal(files);
      const ids = files.map((f) => f.artifactId);

      const put = (body: object, key = r.apiKey) =>
        request(app).put(`/api/agents/${r.agent.id}/seal`).set('X-API-Key', key).send(body);
      expect(
        (
          await put({
            artifactIds: ids,
            proof: lib.signReseal(r.agent.id, r.agent.sealHash, r.keys.privateKey),
          })
        ).status
      ).toBe(400);
      const stranger = await createTestUser();
      expect((await put({ artifactIds: ids, proof: 'x' }, stranger.apiKey)).status).toBe(404);

      const res = await put({
        artifactIds: ids,
        proof: lib.signReseal(r.agent.id, sealHash, r.keys.privateKey),
      }).expect(200);
      expect(res.body.data.sealHash).toBe(sealHash);
      expect(res.body.data.sealedFiles).toHaveLength(2);
      expect(await prisma.auditLog.count({ where: { action: 'AGENT_RESEALED' } })).toBe(1);

      // The old seal no longer identifies the agent; the new one does
      const target = { method: 'GET', url: 'https://api.example/x' };
      const old = await request(app)
        .post('/api/agents/verify')
        .send({
          ...target,
          expectedAuthority: new URL(target.url).host,
          headers: signFor(r, target),
        })
        .expect(401);
      expect(old.body.data.error).toMatch(/instruction file changed/);
      await request(app)
        .post('/api/agents/verify')
        .send({
          ...target,
          expectedAuthority: new URL(target.url).host,
          headers: signFor({ ...r, files }, target),
        })
        .expect(200);
    });
  });

  describe('revocation', () => {
    it('lets the owner revoke, after which nothing verifies', async () => {
      const r = await registerAgent();
      const other = await createTestUser();
      await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-API-Key', other.apiKey)
        .expect(404);
      await request(app).post(`/api/agents/${r.agent.id}/revoke`).expect(401);

      const res = await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-API-Key', r.apiKey)
        .send({ reason: '  key leaked  ' })
        .expect(200);
      expect(res.body.data).toMatchObject({ status: 'REVOKED', revokedReason: 'key leaked' });
      expect(await prisma.auditLog.count({ where: { action: 'AGENT_REVOKED' } })).toBe(1);

      // Revoking twice keeps the first record
      const again = await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(200);
      expect(again.body.data.revokedReason).toBe('key leaked');

      await request(app).get(`/api/agents/${r.agent.id}/directory`).expect(404);
      const target = { method: 'GET', url: 'https://api.example/x' };
      const v = await request(app)
        .post('/api/agents/verify')
        .send({
          ...target,
          expectedAuthority: new URL(target.url).host,
          headers: signFor(r, target),
        })
        .expect(401);
      expect(v.body.data.error).toBe('Agent is revoked');

      const art = r.files[0];
      const { sealHash } = lib.computeSeal([art]);
      await request(app)
        .put(`/api/agents/${r.agent.id}/seal`)
        .set('X-API-Key', r.apiKey)
        .send({
          artifactIds: [art.artifactId],
          proof: lib.signReseal(r.agent.id, sealHash, r.keys.privateKey),
        })
        .expect(409);
    });

    it('lets an admin revoke with the admin secret only', async () => {
      const r = await registerAgent();
      await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-Admin-Secret', 'wrong')
        .expect(401);
      const res = await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-Admin-Secret', ADMIN)
        .expect(200);
      expect(res.body.data.status).toBe('REVOKED');
      expect(res.body.data.revokedReason).toBeNull();
      await request(app)
        .post('/api/agents/agt_000000000000000000000000/revoke')
        .set('X-Admin-Secret', ADMIN)
        .expect(404);
    });
  });

  describe('key rotation', () => {
    const target = { method: 'GET', url: 'https://api.example/x' };
    const verify = (r: Registered) =>
      request(app)
        .post('/api/agents/verify')
        .send({
          ...target,
          expectedAuthority: new URL(target.url).host,
          headers: signFor(r, target),
        });
    const rotate = (r: Registered, body: object, key = r.apiKey) =>
      request(app).post(`/api/agents/${r.agent.id}/keys`).set('X-API-Key', key).send(body);

    it('switches to a new key with an overlap window, then lets the owner cut the old key off', async () => {
      const r = await registerAgent();
      const next = lib.generateAgentKeys();
      const proof = lib.signRotation(r.agent.id, next.publicKey, r.agent.sealHash, next.privateKey);

      // Proof must come from the new key, over this agent and seal
      expect(
        (
          await rotate(r, {
            publicKey: next.publicKey,
            proof: lib.signRotation(
              r.agent.id,
              next.publicKey,
              r.agent.sealHash,
              r.keys.privateKey
            ),
          })
        ).status
      ).toBe(400);
      expect(
        (await rotate(r, { publicKey: next.publicKey, proof, overlapSeconds: -1 })).status
      ).toBe(400);
      expect(
        (await rotate(r, { publicKey: next.publicKey, proof, overlapSeconds: 999999999 })).status
      ).toBe(400);
      expect(
        (
          await rotate(r, {
            publicKey: r.keys.publicKey,
            proof: lib.signRotation(
              r.agent.id,
              r.keys.publicKey,
              r.agent.sealHash,
              r.keys.privateKey
            ),
          })
        ).status
      ).toBe(409);
      const stranger = await createTestUser();
      expect((await rotate(r, { publicKey: next.publicKey, proof }, stranger.apiKey)).status).toBe(
        404
      );
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys`)
        .send({ publicKey: next.publicKey, proof })
        .expect(401);

      const res = await rotate(r, {
        publicKey: next.publicKey,
        proof,
        overlapSeconds: 3600,
      }).expect(201);
      expect(res.body.data.publicKey).toBe(next.publicKey);
      expect(res.body.data.keys.map((k: { status: string }) => k.status)).toEqual([
        'current',
        'retiring',
      ]);
      expect(await prisma.auditLog.count({ where: { action: 'AGENT_KEY_ROTATED' } })).toBe(1);

      const rotated = { ...r, keys: next };
      // Both keys work during the overlap, and the directory lists both
      await verify(r).expect(200);
      await verify(rotated).expect(200);
      const dir = await request(app).get(`/api/agents/${r.agent.id}/directory`).expect(200);
      expect(dir.body.keys).toHaveLength(2);

      // The current key cannot be revoked on its own
      const oldKeyid = lib.jwkThumbprint(r.keys.publicKey);
      const newKeyid = lib.jwkThumbprint(next.publicKey);
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys/${newKeyid}/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(409);
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys/${oldKeyid}/revoke`)
        .set('X-API-Key', stranger.apiKey)
        .expect(404);
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys/nope/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(404);

      const cut = await request(app)
        .post(`/api/agents/${r.agent.id}/keys/${oldKeyid}/revoke`)
        .set('X-API-Key', r.apiKey)
        .send({ reason: 'laptop stolen' })
        .expect(200);
      expect(cut.body.data.keys.find((k: { keyid: string }) => k.keyid === oldKeyid).status).toBe(
        'revoked'
      );
      expect(await prisma.auditLog.count({ where: { action: 'AGENT_KEY_REVOKED' } })).toBe(1);

      const old = await verify(r).expect(401);
      expect(old.body.data.error).toBe('Agent key is revoked');
      await verify(rotated).expect(200);

      const list = await request(app).get('/api/agents/revoked').expect(200);
      expect(list.body.data.keys).toEqual([
        expect.objectContaining({ keyid: oldKeyid, agentId: r.agent.id, reason: 'revoked' }),
      ]);
    });

    it('stops the old key straight away with no overlap, and lets an admin revoke a key', async () => {
      const r = await registerAgent();
      const next = lib.generateAgentKeys();
      const proof = lib.signRotation(r.agent.id, next.publicKey, r.agent.sealHash, next.privateKey);
      await rotate(r, { publicKey: next.publicKey, proof, overlapSeconds: 0 }).expect(201);

      const old = await verify(r).expect(401);
      expect(old.body.data.error).toBe('Agent key was rotated out');
      const list = await request(app).get('/api/agents/revoked').expect(200);
      expect(list.body.data.keys[0]).toMatchObject({ agentId: r.agent.id, reason: 'retired' });

      const oldKeyid = lib.jwkThumbprint(r.keys.publicKey);
      await request(app).post(`/api/agents/${r.agent.id}/keys/${oldKeyid}/revoke`).expect(401);
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys/${oldKeyid}/revoke`)
        .set('X-Admin-Secret', ADMIN)
        .expect(200);

      // A revoked agent cannot take a new key
      const again = lib.generateAgentKeys();
      await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(200);
      const revokedList = await request(app).get('/api/agents/revoked').expect(200);
      expect(revokedList.body.data.agents).toEqual([expect.objectContaining({ id: r.agent.id })]);
      await rotate(
        { ...r, keys: next },
        {
          publicKey: again.publicKey,
          proof: lib.signRotation(r.agent.id, again.publicKey, r.agent.sealHash, again.privateKey),
        }
      ).expect(409);
    });
  });

  describe('agent-sealgate-verify/agent against this local server', () => {
    let server: http.Server;
    let apiUrl: string;

    beforeAll(async () => {
      server = http.createServer(app);
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });

    afterAll(async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });

    it('verifies through the key directory, then sees the revocation', async () => {
      const r = await registerAgent();
      const target = { method: 'POST', url: 'https://shop.example/cart', body: '{"sku":"A1"}' };
      const sign = () => ({ ...target, headers: signFor(r, target, { apiUrl }) });

      const ok = await lib.verifyAgentRequest(sign(), { apiUrl });
      expect(ok.valid).toBe(true);
      expect(ok.agent.id).toBe(r.agent.id);

      const viaServer = await lib.verifyWithServer(sign(), {
        apiUrl,
        expectedAuthority: 'shop.example',
      });
      expect(viaServer.valid).toBe(true);

      await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(200);
      const after = await lib.verifyAgentRequest(sign(), { apiUrl });
      expect(after.valid).toBe(false);
      expect(after.error).toMatch(/HTTP 404/);
    });

    it('follows a key rotation, and a pinned verifier picks up revocations from the list', async () => {
      const r = await registerAgent();
      const next = lib.generateAgentKeys();
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys`)
        .set('X-API-Key', r.apiKey)
        .send({
          publicKey: next.publicKey,
          proof: lib.signRotation(r.agent.id, next.publicKey, r.agent.sealHash, next.privateKey),
        })
        .expect(201);
      const target = { method: 'GET', url: 'https://shop.example/a' };
      const signed = (keys: { privateKey: string }) => ({
        ...target,
        headers: signFor({ ...r, keys: keys as Registered['keys'] }, target, { apiUrl }),
      });

      // Live lookups accept both keys during the overlap
      expect((await lib.verifyAgentRequest(signed(r.keys), { apiUrl })).valid).toBe(true);
      expect((await lib.verifyAgentRequest(signed(next), { apiUrl })).valid).toBe(true);

      // Pin the agent record, then revoke the old key on the server
      const pinned = (await request(app).get(`/api/agents/${r.agent.id}`).expect(200)).body.data;
      const revocationUrl = `${apiUrl}/api/agents/revoked`;
      const opts = { agents: [pinned], revocationUrl, revocationTtlSeconds: 0 };
      expect((await lib.verifyAgentRequest(signed(r.keys), opts)).valid).toBe(true);

      const oldKeyid = lib.jwkThumbprint(r.keys.publicKey);
      await request(app)
        .post(`/api/agents/${r.agent.id}/keys/${oldKeyid}/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(200);
      const stale = await lib.verifyAgentRequest(signed(r.keys), opts);
      expect(stale).toMatchObject({ valid: false, error: 'Agent key is revoked' });
      expect((await lib.verifyAgentRequest(signed(next), opts)).valid).toBe(true);

      await request(app)
        .post(`/api/agents/${r.agent.id}/revoke`)
        .set('X-API-Key', r.apiKey)
        .expect(200);
      const gone = await lib.verifyAgentRequest(signed(next), opts);
      expect(gone).toMatchObject({ valid: false, error: 'Agent is revoked' });

      // A list that never loaded fails closed
      const blind = await lib.verifyAgentRequest(signed(next), {
        agents: [pinned],
        revocationUrl: 'http://127.0.0.1:1/api/agents/revoked',
      });
      expect(blind.valid).toBe(false);
      expect(blind.error).toMatch(/revocation list/);
    });
  });

  describe('bot gate in front of the app (strict)', () => {
    beforeAll(() => {
      process.env.BOT_GATE_MODE = 'strict';
      resetBotGate();
    });
    afterAll(() => {
      process.env.BOT_GATE_MODE = 'off';
      resetBotGate();
    });

    it('blocks curl and a spoofed Googlebot, lets a browser through', async () => {
      const curl = await request(app)
        .get('/nothing-here')
        .set('User-Agent', 'curl/8.4.0')
        .expect(403);
      expect(curl.body.error.code).toBe('BOT_NOT_VERIFIED');
      await request(app)
        .get('/nothing-here')
        .set(
          'User-Agent',
          'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
        )
        .expect(403);
      await request(app).get('/nothing-here').set('User-Agent', BROWSER).expect(404);
    });

    it('lets a signed agent and a valid API key through, but not a wrong key', async () => {
      const r = await registerAgent();
      const headers = signFor(r, { method: 'GET', url: `${BASE}/nothing-here` });
      await request(app)
        .get('/nothing-here')
        .set('Host', HOST)
        .set('User-Agent', 'deploy-bot/1.0')
        .set(headers)
        .expect(404);
      await request(app)
        .get('/api/usage')
        .set('User-Agent', 'curl/8')
        .set('X-API-Key', r.apiKey)
        .expect(200);
      await request(app)
        .get('/api/usage')
        .set('User-Agent', 'curl/8')
        .set('X-API-Key', 'am_wrong')
        .expect(403);
    });

    it('keeps endpoints made for scripts open', async () => {
      await request(app)
        .get('/health')
        .set('User-Agent', 'curl/8')
        .expect((res) => expect(res.status).not.toBe(403));
      await request(app)
        .get('/api/studio/badge/unknown.svg')
        .set('User-Agent', 'curl/8')
        .expect(200);
      await request(app)
        .post('/api/agents/verify')
        .set('User-Agent', 'curl/8')
        .send({})
        .expect(400);
    });
  });
});
