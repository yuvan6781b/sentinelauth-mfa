import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import authRoutes from './server/routes/auth.routes.ts';
import mfaRoutes from './server/routes/mfa.routes.ts';
import securityRoutes from './server/routes/security.routes.ts';

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  const isProd = process.env.NODE_ENV === 'production';

  app.set('trust proxy', 1);

  // Baseline security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(express.json({ limit: '100kb' }));

  // Structured API route modules
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'sentinel-auth-mfa' });
  });
  app.use('/api/auth', authRoutes);
  app.use('/api/mfa', mfaRoutes);
  app.use('/api/security', securityRoutes);

  // Unknown API endpoints return JSON 404
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.resolve(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelAuth server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SentinelAuth server:', err);
  process.exit(1);
});
