import 'dotenv/config';
import express from 'express';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateRoomId, validateSenderId } from './src/lib/protocol.js';
import { E2eeSyncServer, SyncTokenAuthority } from './src/lib/server/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const RESTRICTED_ROOMS = new Set(['vault-admin-only', 'ops-restricted']);

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '32kb' }));

  const tokenAuthority = new SyncTokenAuthority();

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, wsPath: '/ws' });
  });

  /**
   * Issues short-lived scoped sync tokens for the interactive verification workbench.
   * Restricted rooms (e.g. 'vault-admin-only') are never granted by this demo endpoint
   * so server-side authorization rejection can be demonstrated and verified authentically.
   */
  app.post('/api/auth/token', (req, res) => {
    const body = req.body as { userId?: unknown; rooms?: unknown } | undefined;
    if (!body || typeof body !== 'object') {
      res.status(400).json({ error: 'Request body must be a JSON object' });
      return;
    }

    try {
      validateSenderId(body.userId);
    } catch {
      res.status(400).json({ error: 'Invalid userId format' });
      return;
    }

    if (!Array.isArray(body.rooms) || body.rooms.length === 0 || body.rooms.length > 20) {
      res.status(400).json({ error: 'rooms must be a non-empty array of room IDs' });
      return;
    }

    const grantedRooms: string[] = [];
    for (const r of body.rooms) {
      try {
        validateRoomId(r);
      } catch {
        res.status(400).json({ error: 'Invalid roomId in requested rooms' });
        return;
      }
      if (!RESTRICTED_ROOMS.has(r)) {
        grantedRooms.push(r);
      }
    }

    if (grantedRooms.length === 0) {
      res.status(403).json({ error: 'Requested rooms require elevated authorization' });
      return;
    }

    const token = tokenAuthority.issueToken(body.userId, grantedRooms, 900);
    res.json({
      token,
      userId: body.userId,
      grantedRooms,
      expiresInSeconds: 900,
    });
  });

  const httpServer = createServer(app);
  const syncServer = new E2eeSyncServer({
    httpServer,
    path: '/ws',
    tokenAuthority,
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`edge-e2ee-sync server listening on http://0.0.0.0:${PORT} (ws path /ws)`);
  });

  const shutdown = async () => {
    await syncServer.close();
    httpServer.close(() => process.exit(0));
  };
  process.on('SIGTERM', () => void shutdown());
  process.on('SIGINT', () => void shutdown());
}

void startServer();
