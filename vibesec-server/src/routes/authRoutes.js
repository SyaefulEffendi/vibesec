import { Router } from 'express';
import {
  changePassword,
  completeRegister,
  getMe,
  login,
  logout,
  requestRegisterOtp,
  requestResetOtp,
  resetPassword,
  revokeSessions,
  updateProfile,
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

// Login, Logout, Profil & Keamanan Sesi (Figma 07 & Sesi 27)
authRouter.post('/login', loginIpRateLimiter, login);
authRouter.post('/logout', logout);
authRouter.get('/me', requireAuth, getMe);
authRouter.patch('/profile', requireAuth, updateProfile);
authRouter.post('/change-password', requireAuth, changePassword);
authRouter.post('/revoke-sessions', requireAuth, revokeSessions);

// Lupa & Reset Password 3 langkah (Figma 20, 21, 22, 22b)
authRouter.post('/forgot-password', otpIpRateLimiter, requestResetOtp);
authRouter.post('/forgot-password/verify-otp', verifyResetOtp);
authRouter.post('/forgot-password/reset', resetPassword);

export default authRouter;
