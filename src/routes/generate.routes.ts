import { Router } from 'express';
import { generateController } from '../controllers/generate.controller';
import { authenticate } from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';

const router = Router();

router.post('/', authenticate, rateLimit, generateController.generate.bind(generateController));

export default router;
