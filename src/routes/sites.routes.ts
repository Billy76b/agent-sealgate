import { Router } from 'express';
import { ipRateLimit } from '../middleware/rateLimit';
import { siteService } from '../services/site.service';

const router = Router();

/** POST /api/sites/report — a site's gate sends what it saw (site report key) */
router.post('/report', ipRateLimit('public'), async (req, res, next) => {
  try {
    const stored = await siteService.report(req.headers['x-site-key'], req.body?.visits);
    res.status(202).json({ success: true, data: { stored } });
  } catch (err) {
    next(err);
  }
});

export default router;
