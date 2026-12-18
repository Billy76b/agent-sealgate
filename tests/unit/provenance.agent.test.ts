import { ProvenanceAgent } from '../../src/agents/provenance.agent';
import { ArtifactType, Platform } from '../../src/generated/tenantClient';
import { AgentInput } from '../../src/agents/types';

// Mock fingerprint service — controls what the DB lookup returns
jest.mock('../../src/services/fingerprint.service', () => ({
  hashArtifact: jest.fn().mockReturnValue('deadbeef1234'),
  fingerprintService: {
    lookup: jest.fn(),
  },
}));

import { fingerprintService } from '../../src/services/fingerprint.service';

const agent = new ProvenanceAgent();
const mockLookup = fingerprintService.lookup as jest.Mock;

const baseInput: AgentInput = {
  code: '{"name":"test"}',
  type: ArtifactType.SLASH_COMMAND,
  platform: Platform.CLAUDE_CODE,
  userId: 'u1',
  parsed: { name: 'test' },
  // The agent only looks up fingerprints when a tenant DB is supplied; the
  // lookup itself is mocked above, so any object will do.
  db: {} as any,
};

describe('ProvenanceAgent', () => {
  beforeEach(() => jest.clearAllMocks());

  it('has name ProvenanceAgent', () => {
    expect(agent.name).toBe('ProvenanceAgent');
  });

  describe('KNOWN_BAD fingerprint', () => {
    it('returns BLOCK with confidence 1.0', async () => {
      mockLookup.mockResolvedValue('KNOWN_BAD');
      const r = await agent.run(baseInput);
      expect(r.verdict).toBe('BLOCK');
      expect(r.confidence).toBe(1.0);
    });

    it('includes KNOWN_BAD_FINGERPRINT finding', async () => {
      mockLookup.mockResolvedValue('KNOWN_BAD');
      const r = await agent.run(baseInput);
      expect(r.findings.some((f) => f.category === 'KNOWN_BAD_FINGERPRINT')).toBe(true);
      expect(r.findings[0].severity).toBe('HIGH');
    });
  });

  describe('KNOWN_GOOD fingerprint', () => {
    it('returns PASS with confidence 1.0', async () => {
      mockLookup.mockResolvedValue('KNOWN_GOOD');
      const r = await agent.run(baseInput);
      expect(r.verdict).toBe('PASS');
      expect(r.confidence).toBe(1.0);
    });

    it('returns no findings', async () => {
      mockLookup.mockResolvedValue('KNOWN_GOOD');
      const r = await agent.run(baseInput);
      expect(r.findings).toHaveLength(0);
    });

    it('mentions "previously minted" in reasons', async () => {
      mockLookup.mockResolvedValue('KNOWN_GOOD');
      const r = await agent.run(baseInput);
      expect(r.reasons[0]).toContain('previously minted');
    });
  });

  describe('No fingerprint record', () => {
    it('returns PASS with confidence 1.0', async () => {
      mockLookup.mockResolvedValue(null);
      const r = await agent.run(baseInput);
      expect(r.verdict).toBe('PASS');
      expect(r.confidence).toBe(1.0);
    });

    it('returns no findings', async () => {
      mockLookup.mockResolvedValue(null);
      const r = await agent.run(baseInput);
      expect(r.findings).toHaveLength(0);
    });

    it('mentions "new" artifact in reasons', async () => {
      mockLookup.mockResolvedValue(null);
      const r = await agent.run(baseInput);
      expect(r.reasons[0]).toContain('new');
    });
  });
});
