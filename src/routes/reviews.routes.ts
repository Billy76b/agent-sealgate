import { Router } from 'express';
import { reviewsController } from '../controllers/reviews.controller';
import { authenticate } from '../middleware/auth';

const router = Router();

router.get('/', authenticate, reviewsController.list.bind(reviewsController));

export default router;
