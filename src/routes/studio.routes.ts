import { Response, NextFunction } from 'express';
import { AuthenticatedRequest } from '../types';
import { Router } from 'express';
import { authenticate } from '../middleware/auth';
import { ipRateLimit, rateLimit } from '../middleware/rateLimit';
import { studioController } from '../controllers/studio.controller';
import { resolveArtifactTenant } from '../middleware/artifactTenant';

const router = Router();

/**
 * POST /api/studio/generate
 *
 * Atomic Generate → Self-Critique → 5-Layer Security Review → Mint.
 * Returns a signed artifact with full security report and verification URL.
 *
 * Auth: API key required
 * Rate limit: same as /api/generate
 */
router.post('/generate', authenticate, rateLimit, studioController.generate.bind(studioController));

/**
 * GET /api/studio/verify/:artifactId
 *
 * Public verification endpoint. No auth required.
 * Returns signing metadata and security scan results for any minted artifact.
 */
router.get(
  '/verify/:artifactId',
  ipRateLimit('public'),
  resolveArtifactTenant,
  studioController.verify.bind(studioController)
);

/**
 * GET /api/studio/badge/:artifactId.svg
 *
 * Public shields.io-style SVG badge. Embeddable in README files.
 * No auth required.
 */
router.get(
  '/badge/:artifactId',
  ipRateLimit('public'),
  resolveArtifactTenant,
  studioController.badge.bind(studioController)
);

/**
 * GET /api/studio/revoked/:artifactId
 *
 * Public CRL-equivalent revocation check. No auth required.
 */
router.get(
  '/revoked/:artifactId',
  ipRateLimit('public'),
  resolveArtifactTenant,
  studioController.revokedCheck.bind(studioController)
);

/**
 * POST /api/studio/revoke/:artifactId
 *
 * Revoke a sealed file, as its owner (X-API-Key) or the admin (X-Admin-Secret).
 * Only an admin revoke also marks the content KNOWN_BAD, both as sealed and as
 * submitted, which blocks identical submissions.
 */
router.post(
  '/revoke/:artifactId',
  // The owner's API key, or the admin secret without one
  (req: AuthenticatedRequest, res: Response, next: NextFunction) =>
    req.headers['x-api-key'] ? authenticate(req, res, next) : next(),
  resolveArtifactTenant,
  studioController.revoke.bind(studioController)
);

export default router;
