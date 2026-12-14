import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const isSecureMode = process.env.VITE_SECURE_MODE === 'true';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 3000,
    strictPort: true,
    headers: isSecureMode
      ? {
          'Content-Security-Policy':
            "default-src 'self'; connect-src 'self' http://127.0.0.1:5000 http://localhost:5000 ws://127.0.0.1:3000; style-src 'self' 'unsafe-inline';",
          'X-Frame-Options': 'DENY',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        }
      : {},
  },
});
