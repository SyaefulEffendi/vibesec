import { Router } from 'express';
import {
  completeRegister,
  getMe,
  login,
  requestRegisterOtp,
  requestResetOtp,
  resetPassword,
  verifyRegisterOtp,
  verifyResetOtp,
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

// Lupa & Reset Password 3 langkah (Figma 20, 21, 22, 22b)
authRouter.post('/forgot-password', otpIpRateLimiter, requestResetOtp);
authRouter.post('/forgot-password/verify-otp', verifyResetOtp);
authRouter.post('/forgot-password/reset', resetPassword);

export default authRouter;
