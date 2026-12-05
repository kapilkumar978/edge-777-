import type { IncomingMessage, Server as HttpServer } from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import { ValidationError } from '../errors.js';
import { parseClientWireMessage } from '../protocol.js';
import {
  DEFAULT_MAX_CLOCK_SKEW_MS,
  DEFAULT_MAX_MESSAGE_AGE_MS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  type EncryptedEnvelope,
  type SafeLogger,
  type ServerWireMessage,
} from '../types.js';
import { isRoomAllowed, SyncTokenAuthority } from './auth.js';

export interface AuthenticatedClient {
  userId: string;
  allowedRooms: string[];
  metadata?: Record<string, unknown>;
}

export interface E2eeSyncServerOptions {
  /** Existing Node HTTP server to attach WebSocket upgrade handling to. */
  httpServer?: HttpServer;
  /** WebSocket URL path (default '/ws'). */
  path?: string;
  /** Token authority for default HMAC token verification. */
  tokenAuthority?: SyncTokenAuthority;
  /** Custom async authenticator. Overrides tokenAuthority when provided. */
  authenticate?: (
    token: string,
    request: IncomingMessage,
  ) => Promise<AuthenticatedClient | null> | AuthenticatedClient | null;
  /** Custom room authorization check. Defaults to matching allowedRooms claims. */
  authorizeRoom?: (client: AuthenticatedClient, roomId: string) => Promise<boolean> | boolean;
  /** Auth handshake deadline in ms (default 5,000 ms). */
  authTimeoutMs?: number;
  /** Maximum encrypted payload size in bytes (default 1 MiB). */
  maxPayloadBytes?: number;
  /** Maximum message age accepted by relay replay filter (default 5 min). */
  maxMessageAgeMs?: number;
  /** Maximum future clock skew accepted by relay (default 1 min). */
  maxClockSkewMs?: number;
  /** Max sync messages per connection per 10s window (default 200). */
  rateLimitPer10s?: number;
  /** Optional safe logger (never receives plaintext or encryption keys). */
  logger?: SafeLogger;
}

interface ClientSession {
  id: string;
  ws: WebSocket;
  request: IncomingMessage;
  authenticated: AuthenticatedClient | null;
  rooms: Set<string>;
  authTimer: ReturnType<typeof setTimeout> | null;
  windowStartMs: number;
  windowMessageCount: number;
}

export class E2eeSyncServer {
  private readonly wss: WebSocketServer;
  private readonly path: string;
  private readonly tokenAuthority: SyncTokenAuthority;
  private readonly customAuthenticate?: E2eeSyncServerOptions['authenticate'];
  private readonly customAuthorizeRoom?: E2eeSyncServerOptions['authorizeRoom'];
  private readonly authTimeoutMs: number;
  private readonly maxPayloadBytes: number;
  private readonly maxMessageAgeMs: number;
  private readonly maxClockSkewMs: number;
  private readonly rateLimitPer10s: number;
  private readonly logger?: SafeLogger;

  private attachedHttpServer: HttpServer | null = null;
  private sessionCounter = 0;
  private readonly sessions = new Set<ClientSession>();
  private readonly rooms = new Map<string, Set<ClientSession>>();
  private readonly seenRelayIds = new Map<string, number>();
  private readonly maxSeenRelayIds = 25_000;

  private readonly upgradeHandler = (
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
  ): void => {
    const reqUrl = request.url ?? '/';
    const pathname = reqUrl.split('?')[0];
    if (pathname !== this.path) {
      return;
    }

    this.wss.handleUpgrade(request, socket, head, (ws) => {
      this.wss.emit('connection', ws, request);
    });
  };

  constructor(options: E2eeSyncServerOptions = {}) {
    this.path = options.path ?? '/ws';
    this.tokenAuthority = options.tokenAuthority ?? new SyncTokenAuthority();
    this.customAuthenticate = options.authenticate;
    this.customAuthorizeRoom = options.authorizeRoom;
    this.authTimeoutMs = options.authTimeoutMs ?? 5_000;
    this.maxPayloadBytes = options.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    this.maxMessageAgeMs = options.maxMessageAgeMs ?? DEFAULT_MAX_MESSAGE_AGE_MS;
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    this.rateLimitPer10s = options.rateLimitPer10s ?? 200;
    this.logger = options.logger;

    this.wss = new WebSocketServer({
      noServer: true,
      maxPayload: this.maxPayloadBytes + 16_384,
    });

    this.wss.on('connection', (ws: WebSocket, request: IncomingMessage) => {
      this.handleConnection(ws, request);
    });

    if (options.httpServer) {
      this.attach(options.httpServer);
    }
  }

  public attach(httpServer: HttpServer): void {
    if (this.attachedHttpServer === httpServer) return;
    this.attachedHttpServer = httpServer;
    httpServer.on('upgrade', this.upgradeHandler);
  }

  public getRoomPeerCount(roomId: string): number {
    return this.rooms.get(roomId)?.size ?? 0;
  }

  public getConnectedClientCount(): number {
    return this.sessions.size;
  }

  public async close(): Promise<void> {
    if (this.attachedHttpServer) {
      this.attachedHttpServer.off('upgrade', this.upgradeHandler);
      this.attachedHttpServer = null;
    }

    for (const session of this.sessions) {
      if (session.authTimer) {
        clearTimeout(session.authTimer);
        session.authTimer = null;
      }
      try {
        session.ws.close(1001, 'Server shutting down');
      } catch {
        // Ignore
      }
    }
    this.sessions.clear();
    this.rooms.clear();
    this.seenRelayIds.clear();

    await new Promise<void>((resolve) => {
      this.wss.close(() => resolve());
    });
  }

  private handleConnection(ws: WebSocket, request: IncomingMessage): void {
    const session: ClientSession = {
      id: `sess-${++this.sessionCounter}`,
      ws,
      request,
      authenticated: null,
      rooms: new Set(),
      authTimer: null,
      windowStartMs: Date.now(),
      windowMessageCount: 0,
    };

    this.sessions.add(session);

    session.authTimer = setTimeout(() => {
      if (!session.authenticated) {
        this.send(ws, {
          type: 'error',
          code: 'AUTH_FAILED',
          message: 'Authentication timeout',
        });
        ws.close(4001, 'Authentication timeout');
      }
    }, this.authTimeoutMs);

    ws.on('message', (data) => {
      const rawText = typeof data === 'string' ? data : data.toString('utf8');
      void this.handleMessage(session, rawText);
    });

    ws.on('close', () => {
      this.cleanupSession(session);
    });

    ws.on('error', () => {
      this.logger?.warn('WebSocket client error', { sessionId: session.id });
    });
  }

  private async handleMessage(session: ClientSession, rawText: string): Promise<void> {
    let msg;
    try {
      msg = parseClientWireMessage(rawText, this.maxPayloadBytes);
    } catch (err) {
      const message = err instanceof ValidationError ? err.message : 'Invalid wire message';
      this.send(session.ws, {
        type: 'error',
        code: 'INVALID_ENVELOPE',
        message,
      });
      return;
    }

    if (msg.type === 'ping') {
      this.send(session.ws, { type: 'pong', ts: msg.ts });
      return;
    }

    if (msg.type === 'auth') {
      await this.handleAuth(session, msg.token);
      return;
    }

    if (!session.authenticated) {
      this.send(session.ws, {
        type: 'error',
        code: 'AUTH_FAILED',
        message: 'Client must authenticate before issuing room or sync commands',
      });
      session.ws.close(4001, 'Unauthorized');
      return;
    }

    switch (msg.type) {
      case 'join':
        await this.handleJoin(session, msg.roomId);
        break;
      case 'leave':
        this.handleLeave(session, msg.roomId);
        break;
      case 'sync':
        this.handleSync(session, msg.envelope);
        break;
    }
  }

  private async handleAuth(session: ClientSession, token: string): Promise<void> {
    if (session.authTimer) {
      clearTimeout(session.authTimer);
      session.authTimer = null;
    }

    let client: AuthenticatedClient | null = null;
    try {
      if (this.customAuthenticate) {
        client = await this.customAuthenticate(token, session.request);
      } else {
        const payload = this.tokenAuthority.verifyToken(token);
        client = {
          userId: payload.sub,
          allowedRooms: payload.rooms,
        };
      }
    } catch {
      client = null;
    }

    if (!client) {
      this.send(session.ws, {
        type: 'error',
        code: 'AUTH_FAILED',
        message: 'Authentication rejected',
      });
      session.ws.close(4001, 'Authentication failed');
      return;
    }

    session.authenticated = client;
    this.send(session.ws, {
      type: 'auth:ok',
      userId: client.userId,
      rooms: client.allowedRooms,
    });
  }

  private async handleJoin(session: ClientSession, roomId: string): Promise<void> {
    const client = session.authenticated;
    if (!client) return;

    let authorized = false;
    try {
      authorized = this.customAuthorizeRoom
        ? await this.customAuthorizeRoom(client, roomId)
        : isRoomAllowed(client.allowedRooms, roomId);
    } catch {
      authorized = false;
    }

    if (!authorized) {
      this.send(session.ws, {
        type: 'error',
        code: 'UNAUTHORIZED_ROOM',
        message: `Access denied for room ${roomId}`,
        roomId,
      });
      return;
    }

    let members = this.rooms.get(roomId);
    if (!members) {
      members = new Set();
      this.rooms.set(roomId, members);
    }

    const existingPeers: string[] = [];
    for (const peer of members) {
      if (peer !== session && peer.authenticated) {
        existingPeers.push(peer.authenticated.userId);
        this.send(peer.ws, {
          type: 'peer:joined',
          roomId,
          peerId: client.userId,
        });
      }
    }

    members.add(session);
    session.rooms.add(roomId);

    this.send(session.ws, {
      type: 'room:joined',
      roomId,
      peers: existingPeers,
    });
  }

  private handleLeave(session: ClientSession, roomId: string): void {
    if (!session.rooms.delete(roomId)) return;

    const members = this.rooms.get(roomId);
    if (members) {
      members.delete(session);
      if (session.authenticated) {
        for (const peer of members) {
          this.send(peer.ws, {
            type: 'peer:left',
            roomId,
            peerId: session.authenticated.userId,
          });
        }
      }
      if (members.size === 0) {
        this.rooms.delete(roomId);
      }
    }

    this.send(session.ws, {
      type: 'room:left',
      roomId,
    });
  }

  private handleSync(session: ClientSession, envelope: EncryptedEnvelope): void {
    const client = session.authenticated;
    if (!client) return;

    // Rate limit per connection
    const now = Date.now();
    if (now - session.windowStartMs > 10_000) {
      session.windowStartMs = now;
      session.windowMessageCount = 0;
    }
    session.windowMessageCount += 1;
    if (session.windowMessageCount > this.rateLimitPer10s) {
      this.send(session.ws, {
        type: 'error',
        code: 'RATE_LIMITED',
        message: 'Message rate limit exceeded',
        roomId: envelope.roomId,
      });
      return;
    }

    // Room membership check
    if (!session.rooms.has(envelope.roomId)) {
      this.send(session.ws, {
        type: 'error',
        code: 'UNAUTHORIZED_ROOM',
        message: `Not a member of room ${envelope.roomId}`,
        roomId: envelope.roomId,
      });
      return;
    }

    // Sender identity enforcement (prevents impersonation of other users)
    if (envelope.senderId !== client.userId) {
      this.send(session.ws, {
        type: 'error',
        code: 'SENDER_MISMATCH',
        message: 'Envelope senderId does not match authenticated user',
        roomId: envelope.roomId,
      });
      return;
    }

    // Server-side timestamp window & replay dedup check (on opaque envelope metadata only)
    const age = now - envelope.timestamp;
    if (age > this.maxMessageAgeMs || -age > this.maxClockSkewMs) {
      this.send(session.ws, {
        type: 'error',
        code: 'MESSAGE_EXPIRED',
        message: 'Envelope timestamp is outside accepted server window',
        roomId: envelope.roomId,
      });
      return;
    }

    const relayKey = `${envelope.roomId}\u0000${envelope.senderId}\u0000${envelope.msgId}`;
    if (this.seenRelayIds.has(relayKey)) {
      // Silently drop duplicate relay without amplifying to peers
      return;
    }
    this.recordRelayId(relayKey, now);

    // Relay opaque encrypted envelope strictly to other authenticated members in the same room
    const members = this.rooms.get(envelope.roomId);
    if (!members) return;

    const outbound: ServerWireMessage = {
      type: 'sync',
      envelope,
    };
    const serialized = JSON.stringify(outbound);

    for (const peer of members) {
      if (peer !== session && peer.ws.readyState === WebSocket.OPEN) {
        peer.ws.send(serialized);
      }
    }
  }

  private recordRelayId(key: string, now: number): void {
    const expiryCutoff = now - this.maxMessageAgeMs - this.maxClockSkewMs;
    for (const [k, ts] of this.seenRelayIds) {
      if (ts < expiryCutoff) {
        this.seenRelayIds.delete(k);
      } else {
        break;
      }
    }

    this.seenRelayIds.set(key, now);
    while (this.seenRelayIds.size > this.maxSeenRelayIds) {
      const oldest = this.seenRelayIds.keys().next().value;
      if (oldest === undefined) break;
      this.seenRelayIds.delete(oldest);
    }
  }

  private cleanupSession(session: ClientSession): void {
    if (session.authTimer) {
      clearTimeout(session.authTimer);
      session.authTimer = null;
    }

    for (const roomId of Array.from(session.rooms)) {
      const members = this.rooms.get(roomId);
      if (members) {
        members.delete(session);
        if (session.authenticated) {
          for (const peer of members) {
            this.send(peer.ws, {
              type: 'peer:left',
              roomId,
              peerId: session.authenticated.userId,
            });
          }
        }
        if (members.size === 0) {
          this.rooms.delete(roomId);
        }
      }
    }

    session.rooms.clear();
    this.sessions.delete(session);
  }

  private send(ws: WebSocket, msg: ServerWireMessage): void {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(msg));
    }
  }
}
