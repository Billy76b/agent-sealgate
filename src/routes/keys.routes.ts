import { Request, Response, Router } from 'express';
import { signatureService } from '../services/signature.service';
import { ipRateLimit } from '../middleware/rateLimit';

const router = Router();

/**
 * GET /api/keys — the issuer keys a verifier should trust, with key IDs.
 * Pin these out of band; fetching them only tells you what this server says.
 */
router.get('/', ipRateLimit('public'), (_req: Request, res: Response) => {
  res.setHeader('Cache-Control', 'max-age=300');
  res.json({ success: true, data: signatureService.getKeyInfo() });
});

export default router;
