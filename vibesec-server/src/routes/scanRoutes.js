import { Router } from 'express';
import {
  cancelScanSession,
  checkLocalTarget,
  createScanSession,
  getScanSession,
} from '../controllers/scanController.js';
import { requireAuth } from '../middlewares/authMiddleware.js';
import { requireScanQuota } from '../middlewares/quotaMiddleware.js';

const scanRouter = Router();

scanRouter.use(requireAuth);
scanRouter.post('/check-target', checkLocalTarget);
scanRouter.post('/', requireScanQuota, createScanSession);
scanRouter.get('/:id', getScanSession);
scanRouter.post('/:id/cancel', cancelScanSession);

export default scanRouter;
