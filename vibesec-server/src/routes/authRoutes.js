import { Router } from 'express';
import { requestRegisterOtp } from '../controllers/authController.js';
import { otpIpRateLimiter } from '../middlewares/otpRateLimiter.js';

const authRouter = Router();

authRouter.post('/register/request-otp', otpIpRateLimiter, requestRegisterOtp);

export default authRouter;
