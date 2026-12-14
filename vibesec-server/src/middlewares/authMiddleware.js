import jwt from 'jsonwebtoken';
import { prisma } from '../config/prisma.js';
import { sendError } from '../utils/apiResponse.js';

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.trim().length < 16) {
    throw new Error('JWT_SECRET belum dikonfigurasi dengan benar di .env.');
  }
  return secret;
}

export function signAuthToken(user, { expiresIn } = {}) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      role: user.role,
      tv: user.token_version ?? 0,
    },
    getJwtSecret(),
    {
      expiresIn: expiresIn || process.env.JWT_EXPIRES_IN || '7d',
      issuer: 'vibesec-server',
    }
  );
}

/**
 * Middleware proteksi route berbasis JWT + validasi token_version.
 * Memastikan sesi lama langsung tidak berlaku jika pengguna mencabut sesi
 * perangkat lain (FR-AUTH-04).
 */
export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return sendError(res, {
        status: 401,
        message: 'Sesi login diperlukan. Silakan masuk terlebih dahulu.',
        error: 'UNAUTHORIZED',
      });
    }

    const token = authHeader.slice(7).trim();
    if (!token) {
      return sendError(res, {
        status: 401,
        message: 'Token autentikasi kosong atau tidak valid.',
        error: 'UNAUTHORIZED',
      });
    }

    let payload;
    try {
      payload = jwt.verify(token, getJwtSecret(), { issuer: 'vibesec-server' });
    } catch (jwtErr) {
      const expired = jwtErr?.name === 'TokenExpiredError';
      return sendError(res, {
        status: 401,
        message: expired
          ? 'Sesi login telah berakhir. Silakan masuk kembali.'
          : 'Token autentikasi tidak valid.',
        error: expired ? 'TOKEN_EXPIRED' : 'INVALID_TOKEN',
      });
    }

    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: {
        id: true,
        full_name: true,
        email: true,
        role: true,
        is_verified: true,
        token_version: true,
        daily_scan_count: true,
        last_scan_date: true,
        created_at: true,
      },
    });

    if (!user || !user.is_verified) {
      return sendError(res, {
        status: 401,
        message: 'Akun tidak ditemukan atau belum terverifikasi.',
        error: 'UNAUTHORIZED',
      });
    }

    if (typeof payload.tv !== 'number' || user.token_version !== payload.tv) {
      return sendError(res, {
        status: 401,
        message: 'Sesi ini telah dicabut. Silakan masuk kembali.',
        error: 'SESSION_REVOKED',
      });
    }

    req.user = user;
    return next();
  } catch (err) {
    return next(err);
  }
}

export function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'ADMIN') {
    return sendError(res, {
      status: 403,
      message: 'Akses ditolak. Fitur ini hanya untuk Administrator.',
      error: 'FORBIDDEN',
    });
  }
  return next();
}
