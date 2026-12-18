import { Router } from 'express';
import { artifactsController } from '../controllers/artifacts.controller';
import { authenticate } from '../middleware/auth';

const router = Router();

router.get('/', authenticate, artifactsController.list.bind(artifactsController));

export default router;
