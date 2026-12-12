export function sendSuccess(res, { message = 'Berhasil', data = null, status = 200 } = {}) {
  return res.status(status).json({
    success: true,
    message,
    data,
    error: null,
  });
}

export function sendError(
  res,
  { message = 'Terjadi kesalahan pada server.', error = null, status = 500, data = null } = {}
) {
  return res.status(status).json({
    success: false,
    message,
    data,
    error,
  });
}
