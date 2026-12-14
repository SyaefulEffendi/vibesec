import { Router } from 'express';
import {
  createProject,
  deleteProject,
  getProjectDetail,
  listProjects,
} from '../controllers/projectController.js';
import { requireAuth } from '../middlewares/authMiddleware.js';

const projectRouter = Router();

projectRouter.use(requireAuth);
projectRouter.get('/', listProjects);
projectRouter.post('/', createProject);
projectRouter.get('/:id', getProjectDetail);
projectRouter.delete('/:id', deleteProject);

export default projectRouter;
