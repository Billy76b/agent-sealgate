/** Owner domain proof by DNS TXT record. */
import { controlPrisma } from '../../src/config/controlPlane';
import { AgentService } from '../../src/services/agent.service';
import { checkDomain, domainRecord, parseDomain } from '../../src/utils/ownerDomain';

jest.mock('../../src/config/controlPlane', () => ({
  controlPrisma: { agent: { findUnique: jest.fn(), update: jest.fn() } },
}));

const agents = controlPrisma.agent as unknown as { findUnique: jest.Mock; update: jest.Mock };
const dnsError = (code: string) => () => Promise.reject(Object.assign(new Error(code), { code }));
const published = (userId: string) => async () => [[domainRecord(userId, 'example.com').value]];

const row = (extra: Record<string, unknown> = {}) => ({
  id: 'agt_1',
  userId: 'u1',
  owner: 'Anyone',
  name: 'helper',
  publicKey: 'k',
  keyThumbprint: 't',
  sealHash: 's',
  status: 'ACTIVE',
  revokedAt: null,
  revokedReason: null,
  createdAt: new Date(),
  domain: null,
  domainCheckedAt: null,
  artifacts: [],
  keys: [],
  ...extra,
});

const service = (lookup: () => Promise<string[][]>) => new AgentService(undefined, lookup);
const hoursAgo = (n: number) => new Date(Date.now() - n * 3600_000);

beforeEach(() => jest.clearAllMocks());

describe('owner domain', () => {
  it('accepts domain names only', () => {
    expect(parseDomain(' Example.COM. ')).toBe('example.com');
    expect(parseDomain('a.b.example.co.uk')).toBe('a.b.example.co.uk');
    for (const bad of [
      'localhost',
      '127.0.0.1',
      'https://x.com',
      'a b.com',
      '-a.com',
      'x.com/y',
      5,
    ]) {
      expect(parseDomain(bad)).toBeNull();
    }
  });

  it('reads the record, split or not, and tells missing from unreachable', async () => {
    const { value } = domainRecord('u1', 'example.com');
    const split = async () => [['other'], [value.slice(0, 20), value.slice(20)]];
    expect(await checkDomain(split, 'u1', 'example.com')).toBe('published');
    expect(await checkDomain(published('u2'), 'u1', 'example.com')).toBe('missing');
    expect(await checkDomain(dnsError('ENOTFOUND'), 'u1', 'example.com')).toBe('missing');
    expect(await checkDomain(dnsError('ETIMEOUT'), 'u1', 'example.com')).toBe('unknown');
  });

  it('saves a domain only when the record names this account', async () => {
    agents.findUnique.mockResolvedValue(row());
    await expect(
      service(published('u2')).verifyDomain('u1', 'agt_1', { domain: 'example.com' })
    ).rejects.toThrow('_agent-sealgate.example.com');
    expect(agents.update).not.toHaveBeenCalled();
    await service(published('u1')).verifyDomain('u1', 'agt_1', { domain: 'example.com' });
    expect(agents.update.mock.calls[0][0].data.domain).toBe('example.com');
  });

  it('refuses another account’s agent', async () => {
    agents.findUnique.mockResolvedValue(row());
    await expect(
      service(published('u2')).verifyDomain('u2', 'agt_1', { domain: 'example.com' })
    ).rejects.toThrow('Agent not found');
  });

  it('drops a removed record and keeps a recent one while DNS is down', async () => {
    const held = (hours: number) =>
      row({ domain: 'example.com', domainCheckedAt: hoursAgo(hours) });
    agents.findUnique.mockResolvedValue(held(2));
    expect((await service(dnsError('ENODATA')).get('agt_1'))?.verifiedDomain).toBeNull();
    expect(agents.update.mock.calls[0][0].data.domain).toBeNull();
    expect((await service(dnsError('ETIMEOUT')).get('agt_1'))?.verifiedDomain).toBe('example.com');
    agents.findUnique.mockResolvedValue(held(30));
    expect((await service(dnsError('ETIMEOUT')).get('agt_1'))?.verifiedDomain).toBeNull();
    expect((await service(published('u1')).get('agt_1'))?.verifiedDomain).toBe('example.com');
  });
});
