import { requireAgentSignature } from '../../src/middleware/agentSignature';

describe('requireAgentSignature with allowedDomains', () => {
  const run = async (verifiedDomain: string | null) => {
    const service = {
      verifyRequest: jest.fn().mockResolvedValue({ valid: true, agent: { verifiedDomain } }),
    };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();
    await requireAgentSignature(service as never, { allowedDomains: ['partner.com'] })(
      { method: 'GET', headers: {}, originalUrl: '/', protocol: 'http', get: () => 'x' } as never,
      res as never,
      next
    );
    return { res, next };
  };

  it('admits a listed domain and refuses the rest', async () => {
    expect((await run('partner.com')).next).toHaveBeenCalled();
    for (const other of ['evil.com', null]) {
      const { res, next } = await run(other);
      expect(res.status).toHaveBeenCalledWith(403);
      expect(next).not.toHaveBeenCalled();
    }
  });
});
