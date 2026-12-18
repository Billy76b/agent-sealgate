import { Router } from 'express';
import { reviewController } from '../controllers/review.controller';
import { authenticate } from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';

const router = Router();

router.post('/', authenticate, rateLimit, reviewController.review.bind(reviewController));
router.post('/batch', authenticate, rateLimit, reviewController.batch.bind(reviewController));

export default router;
