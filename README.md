# edge-e2ee-sync

Production-ready End-to-End Encrypted (AES-256-GCM) real-time room synchronization library and authenticated WebSocket relay built on the Web Crypto API. Works in modern browsers and Node.js (20+ / 22+).

## Security Architecture

- **AES-256-GCM Authenticated Encryption**: Every state update is serialized and encrypted client-side with a 256-bit key and 128-bit GCM authentication tag.
- **Unique 96-bit Random IVs**: Every `encryptState` / `publish` call generates a fresh 12-byte IV via `crypto.getRandomValues`.
- **Additional Authenticated Data (AAD)**: Ciphertext is cryptographically bound to `v`, `roomId`, `senderId`, `msgId`, `seq`, and `timestamp`. Modifying any routing or sequence header invalidates the GCM tag.
- **PBKDF2-SHA256 Key Derivation**: Room passphrases derive non-extractable (`extractable: false`) `CryptoKey` objects with a minimum of `100,000` iterations (default `600,000`) and domain-separated or caller-supplied salts. Raw key bytes are never transmitted or logged.
- **Replay & Duplicate Protection**: `ReplayGuard` enforces timestamp age/clock-skew bounds, bounded `msgId` deduplication, and a per-sender sliding sequence bitmap committed only after AES-GCM authentication succeeds.
- **Authenticated WebSocket Relay**: `E2eeSyncServer` verifies HMAC-SHA256 (or custom) session tokens, enforces room-level authorization, checks `envelope.senderId === authenticatedUserId` to prevent impersonation, rate-limits connections, and relays opaque ciphertext without ever holding keys or decrypting payloads.

## Installation

```bash
npm install
```

Build the library (JS + `.d.ts` declarations) and workbench UI:

```bash
npm run build
```

Build only the library declarations & ESM output into `dist/`:

```bash
npm run build:lib
```

## Quick Start

### 1. Production WebSocket Client (Browser & Node.js)

```ts
import { E2eeSyncClient, WebSocketTransport } from 'edge-e2ee-sync';

const transport = new WebSocketTransport({
  url: 'wss://sync.example.com/ws',
  authToken: async () => {
    const res = await fetch('/api/auth/token', { method: 'POST' });
    const data = await res.json();
    return data.token;
  },
  reconnect: {
    enabled: true,
    initialDelayMs: 500,
    maxDelayMs: 15_000,
    maxAttempts: 10,
  },
});

const client = new E2eeSyncClient({
  senderId: 'alice',
  transport,
});

client.onStatus((status) => {
  console.log('Connection status:', status);
});

await client.connect();

const room = await client.joinRoom<{ cursor: { x: number; y: number } }>('room-alpha', {
  passphrase: 'shared-high-entropy-passphrase',
});

const unsubscribe = room.onState((state, meta) => {
  console.log(`Update from ${meta.senderId} (seq ${meta.seq}):`, state);
});

await room.publish({ cursor: { x: 140, y: 220 } });

// Cleanup
unsubscribe();
await room.leave();
await client.disconnect();
```

In Node.js runtimes prior to native `WebSocket` (or if custom TLS/headers are needed), pass `webSocketFactory: (url) => new WebSocket(url)` from `ws`.

### 2. Development-Only In-Memory Sync (`LocalBus`)

`LocalBus` is strictly for local development and automated tests. It throws `PRODUCTION_DISABLED` when `NODE_ENV === 'production'` unless `allowInProduction: true` is passed for test harnesses.

```ts
import { E2eeSyncClient, LocalBus } from 'edge-e2ee-sync';

const bus = new LocalBus();
const alice = new E2eeSyncClient({ senderId: 'alice', transport: bus.createTransport('alice') });
const bob = new E2eeSyncClient({ senderId: 'bob', transport: bus.createTransport('bob') });

await Promise.all([alice.connect(), bob.connect()]);
const aliceRoom = await alice.joinRoom('dev-room', { passphrase: 'dev-secret-passphrase' });
const bobRoom = await bob.joinRoom('dev-room', { passphrase: 'dev-secret-passphrase' });

bobRoom.onState((state) => console.log('Bob decrypted:', state));
await aliceRoom.publish({ hello: 'world' });
```

## WebSocket Server Setup & Backend Requirements

To run `edge-e2ee-sync` in production, your backend must provide:

1. **TLS Termination (`wss://`)**: Deploy behind HTTPS/TLS so session auth tokens and metadata are protected in transit.
2. **Authenticated Session Token Endpoint**: Authenticate users with your identity provider (OAuth, session cookies, etc.) and mint scoped `SyncTokenAuthority` tokens (or supply a custom `authenticate` callback to `E2eeSyncServer`).
3. **Signing Secret (`SYNC_AUTH_SECRET`)**: Set a 32+ byte random secret in `process.env.SYNC_AUTH_SECRET` for stateless/multi-instance HMAC-SHA256 token verification.
4. **Room Authorization Policy**: Provide `authorizeRoom(client, roomId)` (or scoped `rooms` claims on issued tokens) to enforce tenant and room ACLs before relaying frames.

```ts
import { createServer } from 'node:http';
import express from 'express';
import { E2eeSyncServer, SyncTokenAuthority } from 'edge-e2ee-sync/server';

const app = express();
const httpServer = createServer(app);
const authority = new SyncTokenAuthority({
  secret: process.env.SYNC_AUTH_SECRET,
});

const syncServer = new E2eeSyncServer({
  httpServer,
  path: '/ws',
  tokenAuthority: authority,
  authorizeRoom: async (client, roomId) => {
    return client.allowedRooms.includes(roomId);
  },
});

httpServer.listen(3000);
```

## Scripts

- `npm run dev` — Starts the Express + `E2eeSyncServer` (`/ws`) + interactive verification workbench on port `3000`.
- `npm test` — Runs unit and integration tests (AES-256-GCM, wrong keys, IV uniqueness, replay attacks, duplicate messages, Alice-Bob sync, unauthorized server access, connection failures, and reconnection).
- `npm run demo` — Runs a standalone CLI demonstration of LocalBus and authenticated WebSocket E2EE sync.
- `npm run build` — Compiles the workbench UI and emits ESM JS + `.d.ts` declarations to `dist/`.
- `npm run lint` — Runs strict TypeScript type-checking (`tsc --noEmit`).

## Security Limitations & Threat Model

- **Passphrase Strength & Out-of-Band Distribution**: E2EE confidentiality depends on the entropy of the shared room passphrase or pre-shared `CryptoKey`. Weak passphrases are vulnerable to offline dictionary attacks if an attacker captures ciphertext.
- **No Forward Secrecy / Post-Compromise Security**: Using a static room passphrase/key means compromise of that key allows decrypting past captured ciphertexts. Rotate room keys periodically for high-sensitivity rooms.
- **Metadata Visibility**: The relay server cannot read payloads, but it necessarily observes `roomId`, `senderId`, `seq`, `timestamp`, message sizes, and connection timing.
- **Clock Skew**: Replay timestamp validation assumes client and server clocks are synchronized within `maxClockSkewMs` (default `60s`) and `maxMessageAgeMs` (default `5m`).
- **Endpoint Trust**: Compromised client devices or malicious browser extensions with access to the DOM/JS runtime can read plaintext before encryption or after decryption.
