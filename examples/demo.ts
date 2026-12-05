import { createServer } from 'node:http';
import { WebSocket as WsClient } from 'ws';
import {
  E2eeSyncClient,
  LocalBus,
  WebSocketTransport,
  type WebSocketLike,
} from '../src/lib/index.js';
import { E2eeSyncServer, SyncTokenAuthority } from '../src/lib/server/index.js';

async function runDemo(): Promise<void> {
  console.log('--- 1. Development LocalBus E2EE Demo ---');
  const bus = new LocalBus();
  const aliceLocal = new E2eeSyncClient({
    senderId: 'alice',
    transport: bus.createTransport('alice'),
  });
  const bobLocal = new E2eeSyncClient({
    senderId: 'bob',
    transport: bus.createTransport('bob'),
  });

  await Promise.all([aliceLocal.connect(), bobLocal.connect()]);
  const aliceRoom = await aliceLocal.joinRoom<{ note: string }>('dev-room', {
    passphrase: 'demo-room-passphrase',
  });
  const bobRoom = await bobLocal.joinRoom<{ note: string }>('dev-room', {
    passphrase: 'demo-room-passphrase',
  });

  bobRoom.onState((state, meta) => {
    console.log(`[LocalBus] Bob decrypted from ${meta.senderId} (seq ${meta.seq}):`, state);
  });

  await aliceRoom.publish({ note: 'Encrypted via Web Crypto AES-256-GCM on LocalBus' });
  await new Promise((r) => setTimeout(r, 50));
  await Promise.all([aliceLocal.disconnect(), bobLocal.disconnect()]);
  bus.close();

  console.log('\n--- 2. Production WebSocket Relay E2EE Demo ---');
  const authority = new SyncTokenAuthority();
  const httpServer = createServer();
  const syncServer = new E2eeSyncServer({
    httpServer,
    path: '/ws',
    tokenAuthority: authority,
  });

  await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', () => resolve()));
  const addr = httpServer.address();
  if (!addr || typeof addr !== 'object') throw new Error('Failed to bind demo server');
  const wsUrl = `ws://127.0.0.1:${addr.port}/ws`;

  const wsFactory = (u: string) => new WsClient(u) as unknown as WebSocketLike;

  const aliceWs = new E2eeSyncClient({
    senderId: 'alice',
    transport: new WebSocketTransport({
      url: wsUrl,
      authToken: () => authority.issueToken('alice', ['prod-room']),
      webSocketFactory: wsFactory,
    }),
  });
  const bobWs = new E2eeSyncClient({
    senderId: 'bob',
    transport: new WebSocketTransport({
      url: wsUrl,
      authToken: () => authority.issueToken('bob', ['prod-room']),
      webSocketFactory: wsFactory,
    }),
  });

  await Promise.all([aliceWs.connect(), bobWs.connect()]);
  const aliceProd = await aliceWs.joinRoom<{ counter: number }>('prod-room', {
    passphrase: 'production-shared-secret',
  });
  const bobProd = await bobWs.joinRoom<{ counter: number }>('prod-room', {
    passphrase: 'production-shared-secret',
  });

  bobProd.onState((state, meta) => {
    console.log(`[WebSocket] Bob decrypted from ${meta.senderId} (seq ${meta.seq}):`, state);
  });

  const envelope = await aliceProd.publish({ counter: 1 });
  console.log('[WebSocket] Relayed envelope ciphertext preview:', {
    roomId: envelope.roomId,
    iv: envelope.iv,
    ciphertextBytes: Buffer.from(envelope.ciphertext, 'base64').byteLength,
  });

  await new Promise((r) => setTimeout(r, 100));
  await Promise.all([aliceWs.disconnect(), bobWs.disconnect()]);
  await syncServer.close();
  await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  console.log('\nDemo completed cleanly.');
}

void runDemo();
