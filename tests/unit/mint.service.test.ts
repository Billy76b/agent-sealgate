import { prisma as mockDb } from '../../src/config/database';
import { MintService } from '../../src/services/mint.service';

const mockReview = {
  id: 'review_1',
  userId: 'user_1',
  platform: 'CLAUDE_CODE',
  format: 'JSON',
  artifactType: 'SLASH_COMMAND',
  code: '{"name":"deploy","description":"Deploy","prompt":"Run it"}',
  status: 'PASSED',
  riskScore: 5,
  findings: [],
  mintedAt: null,
  mintedId: null,
  createdAt: new Date(),
};

const mockArtifact = { id: 'artifact_1' };

const mockReviewRecordFindUnique = jest.fn();
const mockSignArtifact = jest.fn().mockReturnValue({ signature: 'sig123', publicKey: 'pub123' });

// Interactive transaction mock — executes the callback with a mock tx object
// and returns whatever the callback returns, matching Prisma's $transaction(async tx => ...) API.
const mockTx = {
  artifact: { create: jest.fn().mockResolvedValue(mockArtifact) },
  reviewRecord: {
    update: jest.fn().mockResolvedValue({}),
    updateMany: jest.fn().mockResolvedValue({ count: 1 }),
  },
  usageRecord: { upsert: jest.fn().mockResolvedValue({}) },
};

jest.mock('../../src/services/artifactIndex.service', () => ({
  artifactIndexService: { record: jest.fn().mockResolvedValue(undefined) },
}));

jest.mock('../../src/config/database', () => ({
  prisma: {
    reviewRecord: {
      findUnique: (...args: any[]) => mockReviewRecordFindUnique(...args),
    },
    $transaction: jest.fn().mockImplementation(async (callback: (tx: typeof mockTx) => unknown) => {
      return callback(mockTx);
    }),
    artifactFingerprint: {
      findUnique: jest.fn().mockResolvedValue(null),
      upsert: jest.fn().mockResolvedValue({}),
    },
  },
}));

jest.mock('../../src/services/signature.service', () => ({
  ...jest.requireActual('../../src/services/signature.service'),
  signatureService: {
    signArtifact: (...args: any[]) => mockSignArtifact(...args),
  },
}));

// fingerprintService.store is fire-and-forget — mock it to prevent unhandled promise rejection
jest.mock('../../src/services/fingerprint.service', () => ({
  hashArtifact: jest.fn().mockReturnValue('deadbeef'),
  fingerprintService: {
    store: jest.fn().mockResolvedValue(undefined),
    lookup: jest.fn().mockResolvedValue(null),
  },
}));

const service = new MintService();

beforeEach(() => {
  jest.clearAllMocks();
  mockSignArtifact.mockReturnValue({ signature: 'sig123', publicKey: 'pub123' });
  mockTx.artifact.create.mockResolvedValue(mockArtifact);
  mockTx.reviewRecord.update.mockResolvedValue({});
  mockTx.reviewRecord.updateMany.mockResolvedValue({ count: 1 });
  mockTx.usageRecord.upsert.mockResolvedValue({});
});

describe('MintService', () => {
  describe('happy path', () => {
    it('mints a PASSED review and returns MintResult', async () => {
      mockReviewRecordFindUnique.mockResolvedValue(mockReview);

      const result = await service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' });

      expect(result.reviewId).toBe('review_1');
      expect(result.artifactId).toBe('artifact_1');
      expect(result.signature).toBe('sig123');
      expect(result.publicKey).toBe('pub123');
      expect(result.platform).toBe('CLAUDE_CODE');
      expect(result.type).toBe('SLASH_COMMAND');
    });

    it('allows minting a WARNING review', async () => {
      mockReviewRecordFindUnique.mockResolvedValue({
        ...mockReview,
        status: 'WARNING',
        riskScore: 35,
      });

      const result = await service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' });
      expect(result.artifactId).toBe('artifact_1');
    });

    it('includes label in provenance when provided', async () => {
      mockReviewRecordFindUnique.mockResolvedValue(mockReview);

      await service.mint(mockDb as any, {
        userId: 'user_1',
        reviewId: 'review_1',
        label: 'Approved by sec team',
      });

      const signedCode = mockSignArtifact.mock.calls[0][0].code;
      const parsed = JSON.parse(signedCode);
      expect(parsed._provenance.label).toBe('Approved by sec team');
      expect(parsed._provenance.ai_generated).toBe(false);
    });

    it('collapses artifact create + both review updates + usage into one transaction', async () => {
      mockReviewRecordFindUnique.mockResolvedValue(mockReview);

      await service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' });

      // artifact created inside transaction
      expect(mockTx.artifact.create).toHaveBeenCalledTimes(1);
      // claimed once, then linked to the artifact
      expect(mockTx.reviewRecord.updateMany).toHaveBeenCalledTimes(1);
      expect(mockTx.reviewRecord.update).toHaveBeenCalledTimes(1);
      expect(mockTx.reviewRecord.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ mintedId: 'artifact_1' }),
        })
      );
      // usage upsert inside transaction
      expect(mockTx.usageRecord.upsert).toHaveBeenCalledTimes(1);
    });
  });

  describe('ownership check', () => {
    it('throws 403 when review belongs to a different user', async () => {
      mockReviewRecordFindUnique.mockResolvedValue({ ...mockReview, userId: 'other_user' });

      await expect(
        service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' })
      ).rejects.toMatchObject({ statusCode: 403 });
    });
  });

  describe('not found', () => {
    it('throws 404 when review does not exist', async () => {
      mockReviewRecordFindUnique.mockResolvedValue(null);

      await expect(
        service.mint(mockDb as any, { userId: 'user_1', reviewId: 'bad_id' })
      ).rejects.toMatchObject({ statusCode: 404 });
    });
  });

  describe('double-mint prevention', () => {
    it('throws 409 when review is already minted', async () => {
      mockReviewRecordFindUnique.mockResolvedValue({
        ...mockReview,
        mintedAt: new Date(),
        mintedId: 'existing_artifact',
      });

      await expect(
        service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' })
      ).rejects.toMatchObject({ statusCode: 409 });
    });
  });

  describe('FAILED review block', () => {
    it('throws 422 when review status is FAILED', async () => {
      mockReviewRecordFindUnique.mockResolvedValue({
        ...mockReview,
        status: 'FAILED',
        riskScore: 80,
      });

      await expect(
        service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' })
      ).rejects.toMatchObject({ statusCode: 422 });
    });
  });

  describe('provenance injection', () => {
    it('sets ai_generated: false in _provenance', async () => {
      mockReviewRecordFindUnique.mockResolvedValue(mockReview);

      await service.mint(mockDb as any, { userId: 'user_1', reviewId: 'review_1' });

      const signedCode = mockSignArtifact.mock.calls[0][0].code;
      const parsed = JSON.parse(signedCode);
      expect(parsed._provenance.ai_generated).toBe(false);
      expect(parsed._provenance.operation).toBe('mint');
      expect(parsed._provenance.review_id).toBe('review_1');
    });
  });
});
