import { Router } from 'express';
import { usageController } from '../controllers/usage.controller';
import { authenticate } from '../middleware/auth';

const router = Router();

// Get usage statistics
router.get('/', authenticate, usageController.getUsage.bind(usageController));

export default router;
