import nacl from 'tweetnacl';
import { PqSignatureService } from '../../src/services/pqSignature.service';
import { SignatureService } from '../../src/services/signature.service';

const { verify, verifySignature } = require('../../packages/agent-sealgate-verify');

const ed = nacl.sign.keyPair();
const edKey = Buffer.from(ed.publicKey).toString('base64');
const seed = Buffer.alloc(32, 7).toString('base64');
const service = new PqSignatureService({ PQ_SIGNING_KEY_SEED: seed });

const fields = {
  artifactId: 'a1',
  code: '{"name":"demo"}',
  type: 'SKILL',
  userId: 'u1',
  timestamp: '2026-12-31T00:00:00.000Z',
};
const message = SignatureService.canonical(fields);
const oldSeal = {
  ...fields,
  signatureVersion: 2,
  publicKey: edKey,
  signature: Buffer.from(nacl.sign.detached(Buffer.from(message), ed.secretKey)).toString('base64'),
};

describe('post-quantum seal signatures', () => {
  let both: any;
  let pqKey: string;

  beforeAll(async () => {
    const pq = (await service.sign(message))!;
    pqKey = pq.publicKey;
    both = { ...oldSeal, signatures: [pq] };
  });

  it('is off without a key', async () => {
    const off = new PqSignatureService({});
    expect(await off.sign(message)).toBeNull();
    expect(await off.getKeys()).toEqual([]);
  });

  it('refuses to reuse the Ed25519 seed', () => {
    expect(
      () => new PqSignatureService({ PQ_SIGNING_KEY_SEED: seed, SIGNING_KEY_SEED: seed })
    ).toThrow(/differ/);
  });

  it('keeps old Ed25519-only seals valid', async () => {
    expect(await verifySignature(oldSeal, { trustedKeys: [edKey] })).toBe(true);
  });

  it('checks both signatures on a new seal', async () => {
    expect(await verifySignature(both, { trustedKeys: [edKey], trustedPqKeys: [pqKey] })).toBe(true);
    expect(await service.verify(message, both.signatures[0].signature, pqKey)).toBe(true);
  });

  it('lets a checker without a PQ key accept a new seal', async () => {
    expect(await verifySignature(both, { trustedKeys: [edKey] })).toBe(true);
  });

  it('rejects a stripped, altered or unpinned second signature', async () => {
    const options = { trustedKeys: [edKey], trustedPqKeys: [pqKey] };
    expect(await verifySignature(oldSeal, options)).toBe(false);

    const bad = Buffer.from(both.signatures[0].signature, 'base64');
    bad[10] ^= 1;
    const altered = { ...both, signatures: [{ ...both.signatures[0], signature: bad.toString('base64') }] };
    expect(await verifySignature(altered, options)).toBe(false);

    const other = new PqSignatureService({
      PQ_SIGNING_KEY_SEED: Buffer.alloc(32, 9).toString('base64'),
    });
    const forged = { ...oldSeal, signatures: [await other.sign(message)] };
    expect(await verifySignature(forged, options)).toBe(false);
    expect(await service.verify(message, (await other.sign(message))!.signature, pqKey)).toBe(false);
  });

  it('fails closed on an unusable pinned key', async () => {
    const result = await verify(both, {
      trustedKeys: [edKey],
      trustedPqKeys: ['not-a-key'],
      offline: true,
    });
    expect(result.valid).toBe(false);
  });
});
