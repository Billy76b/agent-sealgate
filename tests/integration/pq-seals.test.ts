/**
 * With a post-quantum key configured, a minted seal carries both signatures and
 * passes the public check and the standalone verifier.
 */
import request from 'supertest';
import { cleanupDatabase, closeTestConnections, createTestUser } from '../helpers';

// Set before the app loads: the signing service reads it once at start
process.env.PQ_SIGNING_KEY_SEED = Buffer.alloc(32, 5).toString('base64');
const app = require('../../src/app').default;
const verifyLib = require('../../packages/agent-sealgate-verify');

describe('Post-quantum seals end to end', () => {
  beforeEach(cleanupDatabase);

  afterAll(async () => {
    delete process.env.PQ_SIGNING_KEY_SEED;
    await cleanupDatabase();
    await closeTestConnections();
  });

  it('mints a seal that checks on both signatures', async () => {
    const user = await createTestUser();
    const review = await request(app)
      .post('/api/review')
      .set('X-API-Key', user.apiKey)
      .send({
        type: 'SLASH_COMMAND',
        platform: 'CLAUDE_CODE',
        code: JSON.stringify({ name: 'deploy', description: 'Run tests', prompt: 'Run npm test' }),
      })
      .expect(200);
    const mint = await request(app)
      .post('/api/mint')
      .set('X-API-Key', user.apiKey)
      .send({ reviewId: review.body.data.reviewId })
      .expect(200);
    const manifest = mint.body.data.manifest;

    const keys = await request(app).get('/api/keys').expect(200);
    const trustedKeys = [manifest.publicKey];
    const trustedPqKeys = keys.body.data.pqKeys;
    expect(manifest.signatures.map((s: { alg: string }) => s.alg)).toEqual(['ML-DSA-65']);
    expect(trustedPqKeys).toEqual([manifest.signatures[0].publicKey]);
    expect(await verifyLib.verifySignature(manifest, { trustedKeys, trustedPqKeys })).toBe(true);

    const check = await request(app)
      .get(`/api/verify/${manifest.artifactId}`)
      .set('X-API-Key', user.apiKey)
      .expect(200);
    expect(check.body.data.signatureValid).toBe(true);
  });
});
