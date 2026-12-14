import net from 'node:net';

function probeSingle(host, port, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const socket = new net.Socket();
    let done = false;

    const fail = () => {
      if (done) return;
      done = true;
      socket.destroy();
      reject(new Error('unreachable'));
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({
        reachable: true,
        host,
        port,
        latencyMs: Math.max(1, Date.now() - start),
      });
    });
    socket.once('timeout', fail);
    socket.once('error', fail);
    socket.connect(port, host);
  });
}

/**
 * Dual-stack IPv4 + IPv6 reachability check (FR-CONN-02).
 * Mendukung server dev Windows seperti Vite (::1) maupun Express/Laravel (127.0.0.1).
 */
export async function checkLocalTargetReachable(targetUrl, timeoutMs = 2500) {
  const parsed = new URL(targetUrl);
  const port = parsed.port
    ? Number(parsed.port)
    : parsed.protocol === 'https:'
      ? 443
      : 80;
  const host = parsed.hostname.toLowerCase();
  const candidates = host === 'localhost' ? ['127.0.0.1', '::1'] : [host === '[::1]' ? '::1' : host];

  try {
    return await Promise.any(candidates.map((h) => probeSingle(h, port, timeoutMs)));
  } catch {
    return { reachable: false, host, port, latencyMs: null };
  }
}
