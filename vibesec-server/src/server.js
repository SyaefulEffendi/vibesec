import 'dotenv/config';
import http from 'node:http';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { Server as SocketIOServer } from 'socket.io';
import { prisma } from './config/prisma.js';
import { getGeminiModelChain, isGeminiConfigured } from './config/gemini.js';
import adminRouter from './routes/adminRoutes.js';
import authRouter from './routes/authRoutes.js';
import projectRouter from './routes/projectRoutes.js';
import scanRouter from './routes/scanRoutes.js';
import { initScanSocket } from './sockets/scanSocket.js';
import { sendError, sendSuccess } from './utils/apiResponse.js';

const PORT = Number(process.env.PORT || 4000);
const CLIENT_ORIGIN_RAW = process.env.CLIENT_ORIGIN || 'http://localhost:5173';
const ALLOWED_CLIENT_ORIGINS = CLIENT_ORIGIN_RAW.split(',')
  .map((o) => o.trim())
  .filter(Boolean);
const CORS_ORIGIN_OPTION =
  ALLOWED_CLIENT_ORIGINS.length === 1 ? ALLOWED_CLIENT_ORIGINS[0] : ALLOWED_CLIENT_ORIGINS;

const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);

const io = new SocketIOServer(server, {
  maxHttpBufferSize: 15 * 1024 * 1024,
  cors: {
    origin: CORS_ORIGIN_OPTION,
    methods: ['GET', 'POST'],
    credentials: true,
  },
});

app.use(helmet());
app.use(
  cors({
    origin: CORS_ORIGIN_OPTION,
    credentials: true,
  })
);
app.use(express.json({ limit: '2mb' }));

app.use('/api/auth', authRouter);
app.use('/api/projects', projectRouter);
app.use('/api/scans', scanRouter);
app.use('/api/admin', adminRouter);

app.get('/api/health', async (_req, res) => {
  let dbStatus = 'disconnected';
  try {
    await prisma.$queryRaw`SELECT 1`;
    dbStatus = 'connected';
  } catch {
    dbStatus = 'disconnected';
  }

  return sendSuccess(res, {
    message: 'VibeSec Server aktif.',
    data: {
      service: 'vibesec-server',
      version: '3.0.0',
      database: dbStatus,
      aiEngine: 'VibeSec Agent',
      aiReady: isGeminiConfigured(),
      timestamp: new Date().toISOString(),
    },
  });
});

initScanSocket(io);

app.use((_req, res) => {
  return sendError(res, {
    status: 404,
    message: 'Endpoint tidak ditemukan.',
    error: 'NOT_FOUND',
  });
});

app.use((err, _req, res, _next) => {
  console.error('[VibeSec Server Error]', err);
  return sendError(res, {
    status: err.status || 500,
    message: err.publicMessage || 'Terjadi kesalahan internal pada server.',
    error: process.env.NODE_ENV === 'development' ? err.message : 'INTERNAL_ERROR',
  });
});

server.listen(PORT, () => {
  console.log(`[VibeSec Server] Berjalan di http://localhost:${PORT}`);
  console.log(`[VibeSec Server] CORS whitelist: ${ALLOWED_CLIENT_ORIGINS.join(', ')}`);
  console.log(`[VibeSec Server] Gemini model chain: ${getGeminiModelChain().join(' -> ')}`);
});

export { app, io, server };
