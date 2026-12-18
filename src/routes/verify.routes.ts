import { Router } from 'express';
import { verifyController } from '../controllers/verify.controller';
import { resolveArtifactTenant } from '../middleware/artifactTenant';
import { ipRateLimit } from '../middleware/rateLimit';

const router = Router();

// Public — no authentication required
router.get(
  '/:artifactId',
  ipRateLimit('public'),
  resolveArtifactTenant,
  verifyController.verify.bind(verifyController)
);

export default router;
