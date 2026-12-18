import { Router } from 'express';
import {
  cancelScanSession,
  checkLocalTarget,
  createScanSession,
  getScanSession,
  pickLocalProjectFolder,
  retryGeminiRemediation,
  trackPromptCopy,
} from '../controllers/scanController.js';
import { requireAuth } from '../middlewares/authMiddleware.js';
import { requireScanQuota } from '../middlewares/quotaMiddleware.js';

const scanRouter = Router();

scanRouter.use(requireAuth);
scanRouter.post('/pick-local-folder', pickLocalProjectFolder);
scanRouter.post('/check-target', checkLocalTarget);
scanRouter.post('/', requireScanQuota, createScanSession);
scanRouter.get('/:id', getScanSession);
scanRouter.post('/:id/cancel', cancelScanSession);
scanRouter.post('/:id/retry-gemini', retryGeminiRemediation);
scanRouter.post('/:id/track-prompt-copy', trackPromptCopy);

export default scanRouter;
