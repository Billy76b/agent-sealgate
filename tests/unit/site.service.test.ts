import { controlPrisma } from '../../src/config/controlPlane';
import { siteService, KEPT_VISITS } from '../../src/services/site.service';

jest.mock('../../src/config/controlPlane', () => ({
  controlPrisma: {
    gateSite: { count: jest.fn(), create: jest.fn(), findUnique: jest.fn(), deleteMany: jest.fn() },
    gateVisit: { createMany: jest.fn(), findMany: jest.fn(), deleteMany: jest.fn() },
  },
}));

const site = controlPrisma.gateSite as unknown as Record<string, jest.Mock>;
const visit = controlPrisma.gateVisit as unknown as Record<string, jest.Mock>;
const ID = `agt_${'a1'.repeat(12)}`;

beforeEach(() => {
  jest.clearAllMocks();
  site.findUnique.mockResolvedValue({ id: 's1' });
  visit.findMany.mockResolvedValue([]);
});

describe('site reports', () => {
  it('gives a key once and stores only its hash', async () => {
    site.count.mockResolvedValue(0);
    site.create.mockResolvedValue({ id: 's1', name: 'Shop' });
    const made = await siteService.create('u1', ' Shop ');
    expect(made.key).toMatch(/^sgsite_/);
    expect(JSON.stringify(site.create.mock.calls[0][0])).not.toContain(made.key);
  });

  it('refuses an unknown key and an oversized batch', async () => {
    site.findUnique.mockResolvedValue(null);
    await expect(siteService.report('sgsite_x', [{}])).rejects.toThrow('Unknown site key');
    await expect(siteService.report(undefined, [{}])).rejects.toThrow('Unknown site key');
    site.findUnique.mockResolvedValue({ id: 's1' });
    await expect(siteService.report('sgsite_x', new Array(51).fill({}))).rejects.toThrow('1 to 50');
  });

  it('cleans what it stores', async () => {
    const stored = await siteService.report('sgsite_x', [
      { outcome: 'PASSED', reason: 'ok\u0000', method: 'GET', path: '/a?k=SECRET', agentId: ID },
      { outcome: 'PASSED', agentId: 'someone', siteId: 'other' },
      { outcome: 'INVENTED' },
    ]);
    expect(stored).toBe(2);
    const [first, second] = visit.createMany.mock.calls[0][0].data;
    expect(first).toMatchObject({ siteId: 's1', reason: 'ok', path: '/a', agentId: ID });
    expect(second).toMatchObject({ siteId: 's1', agentId: null });
  });

  it('drops the oldest rows past the cap', async () => {
    visit.findMany.mockResolvedValue([{ id: 7 }]);
    await siteService.report('sgsite_x', [{ outcome: 'REFUSED' }]);
    expect(visit.findMany.mock.calls[0][0].skip).toBe(KEPT_VISITS);
    expect(visit.deleteMany).toHaveBeenCalledWith({ where: { siteId: 's1', id: { lte: 7 } } });
  });

  it('removes only the caller’s own site', async () => {
    site.deleteMany.mockResolvedValue({ count: 0 });
    await expect(siteService.remove('u2', 's1')).rejects.toThrow('Site not found');
    expect(site.deleteMany).toHaveBeenCalledWith({ where: { id: 's1', userId: 'u2' } });
  });
});
