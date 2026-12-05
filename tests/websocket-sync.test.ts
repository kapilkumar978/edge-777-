import assert from 'node:assert/strict';
import { createServer, type Server as HttpServer } from 'node:http';
import test from 'node:test';
import { WebSocket as WsClient } from 'ws';
import {
  E2eeSyncClient,
  TransportError,
  WebSocketTransport,
  type ConnectionStatus,
  type WebSocketLike,
} from '../src/lib/index.js';
import { E2eeSyncServer, SyncTokenAuthority } from '../src/lib/server/index.js';

const TEST_ITERATIONS = 100_000;

async function startTestRelayServer(): Promise<{
  httpServer: HttpServer;
  syncServer: E2eeSyncServer;
  authority: SyncTokenAuthority;
  wsUrl: string;
  port: number;
}> {
  const authority = new SyncTokenAuthority();
  const httpServer = createServer((_req, res) => {
    res.writeHead(200);
    res.end('ok');
  });
  const syncServer = new E2eeSyncServer({
    httpServer,
    path: '/ws',
    tokenAuthority: authority,
    authTimeoutMs: 2_000,
  });

  await new Promise<void>((resolve) => {
    httpServer.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = httpServer.address();
  assert.ok(addr && typeof addr === 'object');
  return {
    httpServer,
    syncServer,
    authority,
    wsUrl: `ws://127.0.0.1:${addr.port}/ws`,
    port: addr.port,
  };
}

function wsFactory(url: string): WebSocketLike {
  return new WsClient(url) as unknown as WebSocketLike;
}

test('Alice-Bob end-to-end encrypted WebSocket sync with server relay', async () => {
  const { httpServer, syncServer, authority, wsUrl } = await startTestRelayServer();

  try {
    const aliceTransport = new WebSocketTransport({
      url: wsUrl,
      authToken: () => authority.issueToken('alice', ['room-alpha', 'team:*']),
      webSocketFactory: wsFactory,
      reconnect: { enabled: false },
    });

    const bobTransport = new WebSocketTransport({
      url: wsUrl,
      authToken: () => authority.issueToken('bob', ['room-alpha', 'team:*']),
      webSocketFactory: wsFactory,
      reconnect: { enabled: false },
    });

    const alice = new E2eeSyncClient({
      senderId: 'alice',
      transport: aliceTransport,
      keyDerivation: { iterations: TEST_ITERATIONS },
    });
    const bob = new E2eeSyncClient({
      senderId: 'bob',
      transport: bobTransport,
      keyDerivation: { iterations: TEST_ITERATIONS },
    });

    await Promise.all([alice.connect(), bob.connect()]);

    const aliceRoom = await alice.joinRoom<{ text: string }>('room-alpha', {
      passphrase: 'end-to-end-ws-passphrase',
    });
    const bobRoom = await bob.joinRoom<{ text: string }>('room-alpha', {
      passphrase: 'end-to-end-ws-passphrase',
    });

    const bobReceived = new Promise<{ text: string; senderId: string }>((resolve) => {
      bobRoom.onState((state, meta) => {
        resolve({ text: state.text, senderId: meta.senderId });
      });
    });

    await aliceRoom.publish({ text: 'secret over websocket' });
    const msg = await bobReceived;
    assert.deepEqual(msg, { text: 'secret over websocket', senderId: 'alice' });
    assert.equal(syncServer.getRoomPeerCount('room-alpha'), 2);

    await Promise.all([alice.disconnect(), bob.disconnect()]);
  } finally {
    await syncServer.close();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  }
});

test('Server rejects invalid tokens, unauthorized rooms, and sender spoofing', async () => {
  const { httpServer, syncServer, authority, wsUrl } = await startTestRelayServer();

  try {
    // 1. Invalid token rejected
    const badAuthTransport = new WebSocketTransport({
      url: wsUrl,
      authToken: 'invalid.token.signature',
      webSocketFactory: wsFactory,
      reconnect: { enabled: false },
    });

    await assert.rejects(
      () => badAuthTransport.connect(),
      (err: unknown) => err instanceof TransportError && err.code === 'AUTH_FAILED',
    );
    await badAuthTransport.disconnect();

    // 2. Unauthorized room join rejected
    const malloryTransport = new WebSocketTransport({
      url: wsUrl,
      authToken: () => authority.issueToken('mallory', ['room-public']),
      webSocketFactory: wsFactory,
      reconnect: { enabled: false },
    });
    await malloryTransport.connect();

    await assert.rejects(
      () => malloryTransport.joinRoom('vault-admin-only'),
      (err: unknown) => err instanceof TransportError && err.code === 'UNAUTHORIZED_ROOM',
    );

    // 3. Sender spoofing rejected by server (mallory claiming senderId: 'alice')
    await malloryTransport.joinRoom('room-public');
    const spoofErrors: string[] = [];
    malloryTransport.subscribe({
      onEnvelope: () => {},
      onStatus: () => {},
      onError: (err) => spoofErrors.push(err.message),
    });

    await malloryTransport.sendEnvelope({
      v: 1,
      roomId: 'room-public',
      senderId: 'alice',
      msgId: 'spoofed-msg-1234',
      seq: 1,
      timestamp: Date.now(),
      iv: Buffer.from(new Uint8Array(12)).toString('base64'),
      ciphertext: Buffer.from(new Uint8Array(32)).toString('base64'),
    });

    await new Promise((r) => setTimeout(r, 40));
    assert.ok(spoofErrors.some((m) => m.includes('senderId')));

    await malloryTransport.disconnect();
  } finally {
    await syncServer.close();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  }
});

test('Connection failure and automatic reconnection with room rejoin', async () => {
  // 1. Connection failure to closed port
  const unreachable = new WebSocketTransport({
    url: 'ws://127.0.0.1:1/ws',
    authToken: 'unused',
    webSocketFactory: wsFactory,
    reconnect: { enabled: false },
  });
  const badStatuses: ConnectionStatus[] = [];
  unreachable.subscribe({
    onEnvelope: () => {},
    onStatus: (s) => badStatuses.push(s),
    onError: () => {},
  });

  await assert.rejects(
    () => unreachable.connect(),
    (err: unknown) => err instanceof TransportError && err.code === 'CONNECTION_FAILED',
  );
  assert.ok(badStatuses.includes('error'));
  await unreachable.disconnect();

  // 2. Mid-session drop -> reconnect -> rejoin -> message delivery resumes
  const authority = new SyncTokenAuthority();
  const httpServer = createServer((_req, res) => {
    res.writeHead(200);
    res.end('ok');
  });
  let syncServer = new E2eeSyncServer({
    httpServer,
    path: '/ws',
    tokenAuthority: authority,
  });

  await new Promise<void>((resolve) => {
    httpServer.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = httpServer.address();
  assert.ok(addr && typeof addr === 'object');
  const port = addr.port;
  const wsUrl = `ws://127.0.0.1:${port}/ws`;

  const aliceTransport = new WebSocketTransport({
    url: wsUrl,
    authToken: () => authority.issueToken('alice', ['reconnect-room']),
    webSocketFactory: wsFactory,
    reconnect: { enabled: true, initialDelayMs: 80, maxDelayMs: 300, maxAttempts: 10 },
    heartbeatIntervalMs: 0,
  });

  const bobTransport = new WebSocketTransport({
    url: wsUrl,
    authToken: () => authority.issueToken('bob', ['reconnect-room']),
    webSocketFactory: wsFactory,
    reconnect: { enabled: true, initialDelayMs: 80, maxDelayMs: 300, maxAttempts: 10 },
    heartbeatIntervalMs: 0,
  });

  const alice = new E2eeSyncClient({
    senderId: 'alice',
    transport: aliceTransport,
    keyDerivation: { iterations: TEST_ITERATIONS },
  });
  const bob = new E2eeSyncClient({
    senderId: 'bob',
    transport: bobTransport,
    keyDerivation: { iterations: TEST_ITERATIONS },
  });

  const aliceStatuses: ConnectionStatus[] = [];
  alice.onStatus((s) => aliceStatuses.push(s));

  try {
    await Promise.all([alice.connect(), bob.connect()]);
    const aliceRoom = await alice.joinRoom<{ step: number }>('reconnect-room', {
      passphrase: 'reconnect-passphrase',
    });
    const bobRoom = await bob.joinRoom<{ step: number }>('reconnect-room', {
      passphrase: 'reconnect-passphrase',
    });

    const receivedSteps: number[] = [];
    bobRoom.onState((s) => receivedSteps.push(s.step));

    // Close server abruptly to simulate network/server drop
    await syncServer.close();
    await new Promise((r) => setTimeout(r, 80));

    // Re-attach fresh E2eeSyncServer on the same port
    syncServer = new E2eeSyncServer({
      httpServer,
      path: '/ws',
      tokenAuthority: authority,
    });

    // Wait for both clients to reconnect and rejoin
    const deadline = Date.now() + 4_000;
    while (
      Date.now() < deadline &&
      (alice.getStatus() !== 'connected' ||
        bob.getStatus() !== 'connected' ||
        syncServer.getRoomPeerCount('reconnect-room') < 2)
    ) {
      await new Promise((r) => setTimeout(r, 50));
    }

    assert.equal(alice.getStatus(), 'connected');
    assert.equal(bob.getStatus(), 'connected');
    assert.ok(aliceStatuses.includes('reconnecting'));

    await aliceRoom.publish({ step: 42 });
    await new Promise((r) => setTimeout(r, 80));
    assert.deepEqual(receivedSteps, [42]);
  } finally {
    await Promise.all([alice.disconnect(), bob.disconnect()]);
    await syncServer.close();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  }
});
