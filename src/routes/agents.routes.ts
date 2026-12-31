import { Router, Response, NextFunction } from 'express';
import { agentsController } from '../controllers/agents.controller';
import { authenticate } from '../middleware/auth';
import { requireAgentSignature } from '../middleware/agentSignature';
import { AuthenticatedRequest } from '../types';
import { ipRateLimit } from '../middleware/rateLimit';

const router = Router();

/** Use the API key when one is sent; let the admin secret through without one. */
const authenticateUnlessAdmin = (req: AuthenticatedRequest, res: Response, next: NextFunction) =>
  req.headers['x-admin-secret'] && !req.headers['x-api-key']
    ? next()
    : authenticate(req, res, next);

router.post('/', authenticate, agentsController.register.bind(agentsController));
router.get('/', authenticate, agentsController.list.bind(agentsController));
router.post('/verify', ipRateLimit('public'), agentsController.verify.bind(agentsController));
router.get('/whoami', requireAgentSignature(), agentsController.whoami.bind(agentsController));
router.get('/revoked', ipRateLimit('public'), agentsController.revoked.bind(agentsController));
router.get('/:id', ipRateLimit('public'), agentsController.get.bind(agentsController));
router.get(
  '/:id/directory',
  ipRateLimit('public'),
  agentsController.directory.bind(agentsController)
);
router.post(
  '/:id/domain',
  ipRateLimit('public'),
  authenticate,
  agentsController.verifyDomain.bind(agentsController)
);
router.delete('/:id/domain', authenticate, agentsController.removeDomain.bind(agentsController));
router.put('/:id/seal', authenticate, agentsController.reseal.bind(agentsController));
router.post('/:id/revoke', authenticateUnlessAdmin, agentsController.revoke.bind(agentsController));
router.post('/:id/keys', authenticate, agentsController.rotateKey.bind(agentsController));
router.post(
  '/:id/keys/:keyid/revoke',
  authenticateUnlessAdmin,
  agentsController.revokeKey.bind(agentsController)
);

export default router;
