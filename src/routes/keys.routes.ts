import { NextFunction, Request, Response, Router } from 'express';
import { signatureService } from '../services/signature.service';
import { pqSignatureService } from '../services/pqSignature.service';
import { ipRateLimit } from '../middleware/rateLimit';

const router = Router();

/**
 * GET /api/keys — the issuer keys a verifier should trust, with key IDs.
 * Pin these out of band; fetching them only tells you what this server says.
 */
router.get('/', ipRateLimit('public'), async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const pqKeys = await pqSignatureService.getKeys();
    res.setHeader('Cache-Control', 'max-age=300');
    res.json({
      success: true,
      data: { ...signatureService.getKeyInfo(), ...(pqKeys.length && { pqKeys }) },
    });
  } catch (error) {
    next(error);
  }
});

export default router;
