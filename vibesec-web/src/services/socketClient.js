import { io } from 'socket.io-client';

export const SOCKET_URL =
  import.meta.env.VITE_SOCKET_URL ||
  (import.meta.env.PROD ? undefined : 'http://localhost:4000');

export function createScanSocket() {
  return io(SOCKET_URL, {
    autoConnect: false,
    withCredentials: true,
    transports: ['polling', 'websocket'],
  });
}
