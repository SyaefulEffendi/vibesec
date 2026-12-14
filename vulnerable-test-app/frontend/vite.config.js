import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const isSecureMode = process.env.VITE_SECURE_MODE === 'true';

export default defineConfig({
  plugins: [react()],
  define: {
    __VIBESEC_DEMO_CLIENT_KEY__: JSON.stringify(
      isSecureMode ? null : 'AIzaSyDummyVibeSecTestKey8472910xYz9'
    ),
  },
  server: {
    host: '127.0.0.1',
    port: 3000,
    strictPort: true,
    headers: isSecureMode
      ? {
          'Content-Security-Policy':
            "default-src 'self'; script-src 'self' 'unsafe-inline'; connect-src 'self' http://127.0.0.1:5000 http://localhost:5000 ws://127.0.0.1:3000 ws://localhost:3000; style-src 'self' 'unsafe-inline';",
          'X-Frame-Options': 'DENY',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        }
      : {},
  },
});
