import { Router } from 'express';
import { authController } from '../controllers/auth.controller';
import { authenticateJWT } from '../middleware/jwtAuth';
import { ipRateLimit } from '../middleware/rateLimit';

const router = Router();

router.post('/register', ipRateLimit('auth'), authController.register.bind(authController));
router.post('/login', ipRateLimit('auth'), authController.login.bind(authController));
router.post('/login/jwt', ipRateLimit('auth'), authController.loginWithJWT.bind(authController));
router.post('/refresh', ipRateLimit('auth'), authController.refresh.bind(authController));
router.post('/logout', authController.logout.bind(authController));
router.post('/logout/all', authenticateJWT, authController.logoutAll.bind(authController));
router.get('/me', authenticateJWT, authController.getMe.bind(authController));
router.post('/rotate-key', authenticateJWT, authController.rotateApiKey.bind(authController));
router.post(
  '/forgot-password',
  ipRateLimit('auth'),
  authController.forgotPassword.bind(authController)
);
router.post(
  '/reset-password',
  ipRateLimit('auth'),
  authController.resetPassword.bind(authController)
);
router.delete('/account', authenticateJWT, authController.deleteAccount.bind(authController));

export default router;
