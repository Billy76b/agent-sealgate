// Provenance signing, outbound webhooks and tenant set-up, with the database
// and network mocked.

const webhookFindMany = jest.fn();
const tenantCreate = jest.fn();
const tenantFindUnique = jest.fn();
const tenantUpdate = jest.fn();
const tenantDelete = jest.fn();

jest.mock('../../src/config/controlPlane', () => ({
  controlPrisma: {
    webhookEndpoint: { findMany: (...a: unknown[]) => webhookFindMany(...a) },
    tenantRegistry: {
      create: (...a: unknown[]) => tenantCreate(...a),
      findUnique: (...a: unknown[]) => tenantFindUnique(...a),
      update: (...a: unknown[]) => tenantUpdate(...a),
      delete: (...a: unknown[]) => tenantDelete(...a),
    },
  },
}));

import { createHmac } from 'crypto';
import { signProvenance, verifyProvenance } from '../../src/utils/provenanceHmac';
import { WebhookService } from '../../src/services/webhook.service';
import { NeonService, sharedTenantDatabaseUrl } from '../../src/services/neon.service';

const ENV_KEYS = [
  'PROVENANCE_HMAC_KEY',
  'NEON_API_KEY',
  'NEON_PROJECT_ID',
  'NEON_TEMPLATE_BRANCH_ID',
  'NEON_DB_NAME',
  'NEON_DB_USER',
  'NEON_DB_PASSWORD',
  'TENANT_DATABASE_URL',
  'DATABASE_URL',
];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = global.fetch;
const fetchMock = jest.fn();

beforeEach(() => {
  jest.clearAllMocks();
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  global.fetch = fetchMock as unknown as typeof fetch;
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  global.fetch = realFetch;
  (console.error as jest.Mock).mockRestore();
});

describe('provenance HMAC', () => {
  it('is skipped without a key', () => {
    delete process.env.PROVENANCE_HMAC_KEY;
    expect(signProvenance({ a: 1 })).toBeNull();
    expect(verifyProvenance({ a: 1, _hmac: 'ab' })).toBeNull();
  });

  it('signs in a stable order and verifies', () => {
    process.env.PROVENANCE_HMAC_KEY = 'test-provenance-key';
    const sig = signProvenance({ b: 2, a: 1 })!;
    expect(sig).toBe(signProvenance({ a: 1, b: 2, _hmac: 'ignored' }));
    expect(verifyProvenance({ a: 1, b: 2, _hmac: sig })).toBe(true);
  });

  it('rejects missing, short, wrong and malformed signatures', () => {
    process.env.PROVENANCE_HMAC_KEY = 'test-provenance-key';
    const sig = signProvenance({ a: 1 })!;
    expect(verifyProvenance({ a: 1 })).toBe(false);
    expect(verifyProvenance({ a: 1, _hmac: '' })).toBe(false);
    expect(verifyProvenance({ a: 1, _hmac: 'abcd' })).toBe(false);
    expect(verifyProvenance({ a: 2, _hmac: sig })).toBe(false);
    expect(verifyProvenance({ a: 1, _hmac: 'zz'.repeat(32) })).toBe(false);
  });
});

describe('WebhookService', () => {
  const svc = new WebhookService();
  const payload = svc.buildRevocationPayload('art_1', 'abc');

  it('builds a revocation payload', () => {
    expect(payload).toMatchObject({
      event: 'artifact.revoked',
      artifactId: 'art_1',
      data: { sha256: 'abc' },
    });
  });

  it('skips when the endpoints table is missing or empty', async () => {
    webhookFindMany.mockRejectedValueOnce(new Error('no table'));
    await svc.deliver('u', payload);
    webhookFindMany.mockResolvedValueOnce([]);
    await svc.deliver('u', payload);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('signs when a secret is set and logs failures without throwing', async () => {
    webhookFindMany.mockResolvedValue([
      { url: 'https://a.test/hook', secret: 'shh' },
      { url: 'https://b.test/hook', secret: null },
      { url: 'https://c.test/hook', secret: null },
    ]);
    fetchMock
      .mockResolvedValueOnce({ ok: true, status: 200 })
      .mockResolvedValueOnce({ ok: false, status: 500 })
      .mockRejectedValueOnce(new Error('network'));
    await svc.deliver('u', payload);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    const [, first] = fetchMock.mock.calls[0];
    const expected = createHmac('sha256', 'shh').update(first.body).digest('hex');
    expect(first.headers['X-Sealgate-Signature']).toBe(`sha256=${expected}`);
    expect(fetchMock.mock.calls[1][1].headers['X-Sealgate-Signature']).toBeUndefined();
    expect(console.error).toHaveBeenCalledTimes(2);
  });

  it('logs a non-Error failure too', async () => {
    webhookFindMany.mockResolvedValue([{ url: 'https://a.test/hook', secret: null }]);
    fetchMock.mockRejectedValueOnce('plain failure');
    await svc.deliver('u', payload);
    expect(console.error).toHaveBeenCalled();
  });
});

describe('sharedTenantDatabaseUrl', () => {
  it('prefers TENANT_DATABASE_URL', () => {
    process.env.TENANT_DATABASE_URL = 'postgresql://t@localhost/tenant';
    expect(sharedTenantDatabaseUrl()).toBe('postgresql://t@localhost/tenant');
  });

  it('falls back to the tenant schema of DATABASE_URL', () => {
    delete process.env.TENANT_DATABASE_URL;
    process.env.DATABASE_URL = 'postgresql://u:p@localhost:5432/db?schema=public';
    expect(sharedTenantDatabaseUrl()).toBe('postgresql://u:p@localhost:5432/db?schema=tenant');
  });

  it('needs DATABASE_URL when nothing else is set', () => {
    delete process.env.TENANT_DATABASE_URL;
    delete process.env.DATABASE_URL;
    expect(() => sharedTenantDatabaseUrl()).toThrow(/DATABASE_URL/);
  });
});

describe('NeonService', () => {
  const svc = new NeonService();
  function useNeon() {
    process.env.NEON_API_KEY = 'neon-test';
    process.env.NEON_PROJECT_ID = 'proj';
    process.env.NEON_TEMPLATE_BRANCH_ID = 'tmpl';
  }

  it('uses the shared database without Neon', async () => {
    delete process.env.NEON_API_KEY;
    process.env.TENANT_DATABASE_URL = 'postgresql://t@localhost/tenant';
    await svc.provisionTenant('u1');
    expect(tenantCreate.mock.calls[0][0].data).toMatchObject({
      userId: 'u1',
      neonBranchId: 'dev-shared',
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('creates a Neon branch when configured', async () => {
    useNeon();
    process.env.NEON_DB_NAME = 'db';
    process.env.NEON_DB_USER = 'owner';
    process.env.NEON_DB_PASSWORD = 'pw';
    fetchMock.mockResolvedValue({
      ok: true,
      json: async () => ({ branch: { id: 'br_1' }, endpoints: [{ host: 'ep.neon.test' }] }),
    });
    await svc.provisionTenant('u2');
    expect(fetchMock.mock.calls[0][0]).toContain('/projects/proj/branches');
    expect(tenantCreate.mock.calls[0][0].data).toMatchObject({
      neonBranchId: 'br_1',
      databaseUrl: 'postgresql://owner:pw@ep.neon.test/db?sslmode=require',
    });
  });

  it('uses default database names when not set', async () => {
    useNeon();
    delete process.env.NEON_DB_NAME;
    delete process.env.NEON_DB_USER;
    delete process.env.NEON_DB_PASSWORD;
    fetchMock.mockResolvedValue({
      ok: true,
      json: async () => ({ branch: { id: 'br_2' }, endpoints: [{ host: 'h' }] }),
    });
    await svc.provisionTenant('u3');
    expect(tenantCreate.mock.calls[0][0].data.databaseUrl).toBe(
      'postgresql://sealgate_owner:@h/sealgate?sslmode=require'
    );
  });

  it('reports a failed branch creation', async () => {
    useNeon();
    fetchMock.mockResolvedValue({ ok: false, text: async () => 'quota' });
    await expect(svc.provisionTenant('u4')).rejects.toThrow(/quota/);
  });

  it('does nothing when deleting an unknown tenant', async () => {
    tenantFindUnique.mockResolvedValue(null);
    await svc.deprovisionTenant('nobody');
    expect(tenantUpdate).not.toHaveBeenCalled();
  });

  it('deletes a shared tenant without calling Neon', async () => {
    useNeon();
    tenantFindUnique.mockResolvedValue({ neonBranchId: 'dev-shared' });
    await svc.deprovisionTenant('u1');
    expect(tenantUpdate).toHaveBeenCalled();
    expect(tenantDelete).toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('deletes the Neon branch when configured', async () => {
    useNeon();
    tenantFindUnique.mockResolvedValue({ neonBranchId: 'br_1' });
    fetchMock.mockResolvedValue({ ok: true });
    await svc.deprovisionTenant('u2');
    expect(fetchMock.mock.calls[0][0]).toContain('/branches/br_1');
    expect(fetchMock.mock.calls[0][1].method).toBe('DELETE');
  });
});
