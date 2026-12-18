import { Router } from 'express';
import { mintController } from '../controllers/mint.controller';
import { authenticate } from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';

const router = Router();

router.post('/', authenticate, rateLimit, mintController.mint.bind(mintController));

export default router;
