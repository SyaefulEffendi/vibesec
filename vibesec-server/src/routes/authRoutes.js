import { Router } from 'express';
import {
  completeRegister,
  getMe,
  login,
  requestRegisterOtp,
  verifyRegisterOtp,
} from '../controllers/authController.js';
import { requireAuth } from '../middlewares/authMiddleware.js';
import { loginIpRateLimiter, otpIpRateLimiter } from '../middlewares/otpRateLimiter.js';

const authRouter = Router();

// Registrasi 3 langkah (Figma 08, 09, 09b, 10)
authRouter.post('/register/request-otp', otpIpRateLimiter, requestRegisterOtp);
authRouter.post('/register/verify-otp', verifyRegisterOtp);
authRouter.post('/register/complete', completeRegister);

// Login & Profil Sesi Aktif (Figma 07)
authRouter.post('/login', loginIpRateLimiter, login);
authRouter.get('/me', requireAuth, getMe);

export default authRouter;
