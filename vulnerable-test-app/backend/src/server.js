import express from 'express';

const app = express();
const PORT = Number(process.env.TEST_APP_PORT || 5000);
const HOST = '127.0.0.1';

app.use(express.json());

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    app: 'vulnerable-test-app-backend',
    note: 'Hanya berjalan di 127.0.0.1 untuk pengujian DAST VibeSec.',
  });
});

app.listen(PORT, HOST, () => {
  console.log(`[Vulnerable Test App BE] Berjalan di http://${HOST}:${PORT}`);
});
