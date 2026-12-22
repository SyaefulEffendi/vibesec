import { io } from 'socket.io-client';

export const SOCKET_URL =
  import.meta.env.VITE_SOCKET_URL ||
  (import.meta.env.PROD ? undefined : 'http://localhost:4000');

export function createScanSocket(token) {
  return io(SOCKET_URL, {
    autoConnect: false,
    transports: ['polling', 'websocket'],
    auth: token ? { token } : undefined,
  });
}
