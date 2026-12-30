import nacl from 'tweetnacl';
import { SignatureService } from '../../src/services/signature.service';
import { canonicalV3 } from '../../src/utils/sealFormat';
import { abuseFindings, configFindings } from '../../src/utils/agentAbuseRules';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const verifier = require('../../packages/agent-sealgate-verify');

const seed = () => Buffer.from(nacl.randomBytes(32)).toString('base64');

function seal(code: string) {
  process.env.SIGNING_KEY_SEED = seed();
  const server = new SignatureService();
  const fields = {
    artifactId: 'a1',
    format: 'MARKDOWN',
    type: 'INSTRUCTIONS',
    platform: 'ANY',
    path: 'AGENTS.md',
    code,
    userId: 'u1',
    timestamp: '2026-12-30T00:00:00.000Z',
    review: { id: 'r1', status: 'PASSED', accepted: [] },
  };
  return {
    ...fields,
    signatureVersion: 3,
    signature: server.sign(canonicalV3(fields)),
    publicKey: server.getPublicKey(),
  };
}

const ACTIONS = `---
sealgate-actions:
  read_invoice: allow
  send_payment: approve
---
Pay the invoices.
`;

describe('signing key rotation', () => {
  const original = process.env.SIGNING_KEY_SEED;
  afterAll(() => {
    process.env.SIGNING_KEY_SEED = original;
  });

  it('keeps old seals after a planned rotation and refuses them after a leak', async () => {
    const old = seal('old\n');
    const next = seal('new\n');
    const trustedKeys = [old.publicKey, next.publicKey];

    expect(await verifier.verifySignature(old, { trustedKeys })).toBe(true);

    const leaked = { trustedKeys, revokedKeys: [old.publicKey] };
    expect(await verifier.verifySignature(old, leaked)).toBe(false);
    expect(await verifier.verifySignature(next, leaked)).toBe(true);
  });
});

describe('sealed actions', () => {
  const artifact = seal(ACTIONS);
  const options = { trustedKeys: [artifact.publicKey], offline: true };
  const ask = (action: string, approve?: () => boolean, a = artifact) =>
    verifier
      .authorizeAction(a, action, { ...options, approve })
      .then((r: { allowed: boolean }) => r.allowed);

  it('stops at an action that needs approval until a person says yes', async () => {
    expect(await ask('read_invoice')).toBe(true);
    expect(await ask('send_payment')).toBe(false);
    expect(await ask('send_payment', () => false)).toBe(false);
    expect(await ask('send_payment', () => true)).toBe(true);
    expect(await ask('delete_records', () => true)).toBe(false);
  });

  it('breaks the seal when the list is changed', async () => {
    const changed = { ...artifact, code: artifact.code.replace('approve', 'allow') };
    expect(await ask('send_payment', undefined, changed)).toBe(false);
  });

  it('refuses a list that could be read two ways', () => {
    const twice = {
      ...artifact,
      code: ACTIONS.replace('---\nPay', '  send_payment: allow\n---\nPay'),
    };
    expect(() => verifier.sealedActions(twice)).toThrow();
  });
});

describe('review of an action list', () => {
  const categories = (text: string) => abuseFindings(text).map((f) => f.category);

  it('warns when a risky action needs no approval', () => {
    expect(categories(ACTIONS)).not.toContain('RISKY_ACTION_UNGATED');
    expect(categories(ACTIONS.replace('approve', 'allow'))).toContain('RISKY_ACTION_UNGATED');
    const json = { 'sealgate-actions': { send_payment: 'allow' } };
    expect(configFindings(json).map((f) => f.category)).toContain('RISKY_ACTION_UNGATED');
    expect(verifier.sealedActions({ code: JSON.stringify(json) }).get('send_payment')).toBe(
      'allow'
    );
  });
});
