import { Router } from 'express';
import {
  exportAdminCsv,
  getAdminAccuracy,
  getAdminOverview,
  resetUserDailyQuota,
} from '../controllers/adminController.js';
import { requireAdmin, requireAuth } from '../middlewares/authMiddleware.js';

const adminRouter = Router();

adminRouter.use(requireAuth, requireAdmin);
adminRouter.get('/overview', getAdminOverview);
adminRouter.get('/accuracy', getAdminAccuracy);
adminRouter.get('/export-csv', exportAdminCsv);
adminRouter.post('/users/:id/reset-quota', resetUserDailyQuota);

export default adminRouter;
