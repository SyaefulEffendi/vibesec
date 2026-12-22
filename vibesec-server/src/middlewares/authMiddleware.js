import jwt from 'jsonwebtoken';
import { prisma } from '../config/prisma.js';
import { sendError } from '../utils/apiResponse.js';

export const AUTH_COOKIE_NAME = 'vibesec_session';

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.trim().length < 16) {
    throw new Error('JWT_SECRET belum dikonfigurasi dengan benar di .env.');
  }
  return secret;
}

export function parseCookieHeader(cookieHeader = '') {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const rawVal = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(rawVal);
    } catch {
      cookies[key] = rawVal;
    }
  }
  return cookies;
}

function isHttpsRequest(req) {
  const forwardedProto = String(req?.headers?.['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  return Boolean(req?.secure || forwardedProto === 'https');
}

function parseExpiresInMs(expiresIn = '7d') {
  const str = String(expiresIn || '7d').trim().toLowerCase();
  const match = /^(\d+)\s*([smhd])$/.exec(str);
  if (!match) return 7 * 24 * 60 * 60 * 1000;
  const amount = Number(match[1]);
  const unit = match[2];
  const multipliers = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };
  return amount * (multipliers[unit] || 86_400_000);
}

export function setAuthCookie(res, req, token, { expiresIn = '7d' } = {}) {
  res.cookie(AUTH_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isHttpsRequest(req),
    path: '/',
    maxAge: parseExpiresInMs(expiresIn),
  });
}

export function clearAuthCookie(res, req) {
  res.clearCookie(AUTH_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isHttpsRequest(req),
    path: '/',
  });
}

export function extractAuthTokenFromRequest(req) {
  const cookies = parseCookieHeader(req?.headers?.cookie);
  if (cookies[AUTH_COOKIE_NAME]) {
    return cookies[AUTH_COOKIE_NAME];
  }
  const authHeader = req?.headers?.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return '';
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
 * Middleware proteksi route berbasis JWT (HttpOnly Cookie utama + fallback Bearer)
 * disertai validasi token_version agar sesi perangkat lain bisa dicabut seketika (FR-AUTH-04).
 */
export async function requireAuth(req, res, next) {
  try {
    const token = extractAuthTokenFromRequest(req);
    if (!token) {
      return sendError(res, {
        status: 401,
        message: 'Sesi login diperlukan. Silakan masuk terlebih dahulu.',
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
