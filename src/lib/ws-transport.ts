import { TransportError, ValidationError } from './errors.js';
import { parseServerWireMessage, validateRoomId } from './protocol.js';
import {
  DEFAULT_MAX_PAYLOAD_BYTES,
  type ClientWireMessage,
  type ConnectionStatus,
  type EncryptedEnvelope,
  type SafeLogger,
  type ServerWireMessage,
  type SyncTransport,
  type TransportCallbacks,
} from './types.js';

export interface WebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener?(type: string, listener: (event: unknown) => void): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export interface ReconnectOptions {
  enabled?: boolean;
  initialDelayMs?: number;
  maxDelayMs?: number;
  backoffFactor?: number;
  maxAttempts?: number;
}

export interface WebSocketTransportOptions {
  /** WebSocket endpoint URL (wss:// in production, ws:// for local dev). */
  url: string;
  /** Static auth token or async provider invoked on every (re)connection. */
  authToken: string | (() => string | Promise<string>);
  /** Optional custom WebSocket factory (defaults to globalThis.WebSocket). */
  webSocketFactory?: WebSocketFactory;
  /** Reconnection backoff policy. */
  reconnect?: ReconnectOptions;
  /** Heartbeat ping interval in ms (default 25,000 ms; 0 disables). */
  heartbeatIntervalMs?: number;
  /** Heartbeat pong timeout in ms (default 10,000 ms). */
  heartbeatTimeoutMs?: number;
  /** Auth handshake timeout in ms (default 10,000 ms). */
  authTimeoutMs?: number;
  /** Max queued outbound messages while reconnecting (default 200). */
  maxOutboundQueue?: number;
  /** Maximum encrypted payload bytes (default 1 MiB). */
  maxPayloadBytes?: number;
  /** Maximum seen message IDs cached for transport-level duplicate suppression (default 5,000). */
  maxDedupCacheSize?: number;
  /** Optional safe logger (never receives plaintext or keys). */
  logger?: SafeLogger;
}

interface PendingJoin {
  resolve: () => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const WS_OPEN = 1;

export class WebSocketTransport implements SyncTransport {
  public readonly name = 'websocket';

  private readonly url: string;
  private readonly getToken: () => string | Promise<string>;
  private readonly wsFactory: WebSocketFactory;
  private readonly reconnectConfig: Required<ReconnectOptions>;
  private readonly heartbeatIntervalMs: number;
  private readonly heartbeatTimeoutMs: number;
  private readonly authTimeoutMs: number;
  private readonly maxOutboundQueue: number;
  private readonly maxPayloadBytes: number;
  private readonly maxDedupCacheSize: number;
  private readonly logger?: SafeLogger;

  private ws: WebSocketLike | null = null;
  private status: ConnectionStatus = 'idle';
  private manuallyClosed = false;
  private reconnectAttempts = 0;

  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private heartbeatTimeoutTimer: ReturnType<typeof setTimeout> | null = null;
  private authTimer: ReturnType<typeof setTimeout> | null = null;

  private readonly listeners = new Set<TransportCallbacks>();
  private readonly desiredRooms = new Set<string>();
  private readonly confirmedRooms = new Set<string>();
  private readonly pendingJoins = new Map<string, PendingJoin>();
  private readonly outboundQueue: EncryptedEnvelope[] = [];
  private readonly seenMsgIds = new Map<string, number>();

  private connectResolve: (() => void) | null = null;
  private connectReject: ((err: Error) => void) | null = null;
  private activeConnectPromise: Promise<void> | null = null;

  constructor(options: WebSocketTransportOptions) {
    if (typeof options.url !== 'string' || !/^wss?:\/\/.+/.test(options.url)) {
      throw new TransportError(
        'CONNECTION_FAILED',
        'WebSocket URL must start with ws:// or wss://',
        false,
      );
    }

    this.url = options.url;
    this.getToken =
      typeof options.authToken === 'function' ? options.authToken : () => options.authToken as string;

    if (options.webSocketFactory) {
      this.wsFactory = options.webSocketFactory;
    } else if (typeof globalThis.WebSocket === 'function') {
      this.wsFactory = (u: string) => new globalThis.WebSocket(u) as unknown as WebSocketLike;
    } else {
      throw new TransportError(
        'CONNECTION_FAILED',
        'No WebSocket implementation found. Provide webSocketFactory or run in a WebSocket-capable runtime.',
        false,
      );
    }

    this.reconnectConfig = {
      enabled: options.reconnect?.enabled ?? true,
      initialDelayMs: options.reconnect?.initialDelayMs ?? 500,
      maxDelayMs: options.reconnect?.maxDelayMs ?? 15_000,
      backoffFactor: options.reconnect?.backoffFactor ?? 2,
      maxAttempts: options.reconnect?.maxAttempts ?? 10,
    };

    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 25_000;
    this.heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? 10_000;
    this.authTimeoutMs = options.authTimeoutMs ?? 10_000;
    this.maxOutboundQueue = options.maxOutboundQueue ?? 200;
    this.maxPayloadBytes = options.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    this.maxDedupCacheSize = options.maxDedupCacheSize ?? 5_000;
    this.logger = options.logger;
  }

  public getStatus(): ConnectionStatus {
    return this.status;
  }

  public subscribe(callbacks: TransportCallbacks): () => void {
    this.listeners.add(callbacks);
    return () => {
      this.listeners.delete(callbacks);
    };
  }

  public async connect(): Promise<void> {
    if (this.status === 'connected') return;
    if (this.activeConnectPromise) return this.activeConnectPromise;

    this.manuallyClosed = false;
    this.reconnectAttempts = 0;

    this.activeConnectPromise = new Promise<void>((resolve, reject) => {
      this.connectResolve = resolve;
      this.connectReject = reject;
      this.openSocket(false);
    }).finally(() => {
      this.activeConnectPromise = null;
    });

    return this.activeConnectPromise;
  }

  public async disconnect(): Promise<void> {
    this.manuallyClosed = true;
    this.clearTimers();
    this.desiredRooms.clear();
    this.confirmedRooms.clear();
    this.outboundQueue.length = 0;

    for (const [, pending] of this.pendingJoins) {
      clearTimeout(pending.timer);
      pending.reject(new TransportError('DISCONNECTED', 'Transport disconnected before room join completed'));
    }
    this.pendingJoins.clear();

    if (this.connectReject) {
      this.connectReject(new TransportError('DISCONNECTED', 'Transport disconnected during connect'));
      this.connectResolve = null;
      this.connectReject = null;
    }

    if (this.ws) {
      try {
        this.ws.close(1000, 'Client disconnected');
      } catch {
        // Ignore close errors
      }
      this.ws = null;
    }

    this.setStatus('disconnected');
  }

  public async joinRoom(roomId: string): Promise<void> {
    validateRoomId(roomId);
    this.desiredRooms.add(roomId);

    if (this.confirmedRooms.has(roomId) && this.status === 'connected') {
      return;
    }

    if (this.status !== 'connected') {
      throw new TransportError('DISCONNECTED', 'Cannot join room while transport is not connected');
    }

    await this.sendJoinAndWait(roomId);
  }

  public async leaveRoom(roomId: string): Promise<void> {
    validateRoomId(roomId);
    this.desiredRooms.delete(roomId);
    this.confirmedRooms.delete(roomId);

    const pending = this.pendingJoins.get(roomId);
    if (pending) {
      clearTimeout(pending.timer);
      this.pendingJoins.delete(roomId);
      pending.reject(new TransportError('ROOM_CLOSED', `Left room ${roomId} before join completed`));
    }

    // Remove queued outbound messages for this room
    for (let i = this.outboundQueue.length - 1; i >= 0; i--) {
      if (this.outboundQueue[i]?.roomId === roomId) {
        this.outboundQueue.splice(i, 1);
      }
    }

    if (this.ws && this.ws.readyState === WS_OPEN && this.status === 'connected') {
      this.sendWire({ type: 'leave', roomId });
    }
  }

  public async sendEnvelope(envelope: EncryptedEnvelope): Promise<void> {
    if (this.manuallyClosed || this.status === 'disconnected') {
      throw new TransportError('DISCONNECTED', 'Transport is disconnected');
    }

    if (!this.desiredRooms.has(envelope.roomId)) {
      throw new TransportError('UNAUTHORIZED_ROOM', 'Cannot send to a room that has not been joined');
    }

    if (this.status === 'connected' && this.confirmedRooms.has(envelope.roomId) && this.ws?.readyState === WS_OPEN) {
      this.sendWire({ type: 'sync', envelope });
      return;
    }

    // Buffer during transient reconnect / room rejoin
    if (this.status === 'reconnecting' || this.status === 'connecting' || this.status === 'authenticating') {
      if (this.outboundQueue.length >= this.maxOutboundQueue) {
        throw new TransportError('SEND_FAILED', 'Outbound reconnect queue is full');
      }
      this.outboundQueue.push(envelope);
      return;
    }

    throw new TransportError('SEND_FAILED', 'Unable to send envelope in current transport state');
  }

  private openSocket(isReconnect: boolean): void {
    this.clearTimers();
    this.confirmedRooms.clear();
    this.setStatus(isReconnect ? 'reconnecting' : 'connecting');

    let socket: WebSocketLike;
    try {
      socket = this.wsFactory(this.url);
    } catch (err) {
      const error = new TransportError('CONNECTION_FAILED', 'Failed to construct WebSocket', true, {
        cause: err,
      });
      this.handleConnectionFailure(error, isReconnect);
      return;
    }

    this.ws = socket;

    socket.addEventListener('open', () => {
      if (this.ws !== socket || this.manuallyClosed) return;
      void this.performAuth(socket);
    });

    socket.addEventListener('message', (event: unknown) => {
      if (this.ws !== socket) return;
      void this.handleRawMessage(event);
    });

    socket.addEventListener('error', () => {
      if (this.ws !== socket || this.manuallyClosed) return;
      this.logger?.warn('WebSocket transport error event', { status: this.status });
    });

    socket.addEventListener('close', (event: unknown) => {
      if (this.ws !== socket) return;
      this.ws = null;
      this.clearTimers();
      this.confirmedRooms.clear();

      if (this.manuallyClosed) {
        this.setStatus('disconnected');
        return;
      }

      const closeCode =
        typeof event === 'object' && event !== null && 'code' in event
          ? Number((event as { code?: unknown }).code)
          : 1006;

      // 4001 = Auth failed (non-recoverable without new credentials)
      if (closeCode === 4001) {
        const authErr = new TransportError('AUTH_FAILED', 'Server rejected WebSocket authentication', false);
        this.emitError(authErr);
        this.setStatus('error');
        if (this.connectReject) {
          this.connectReject(authErr);
          this.connectResolve = null;
          this.connectReject = null;
        }
        return;
      }

      const connErr = new TransportError(
        'CONNECTION_FAILED',
        `WebSocket closed unexpectedly (code ${closeCode})`,
        this.reconnectConfig.enabled,
      );
      this.handleConnectionFailure(connErr, isReconnect || this.status === 'connected');
    });
  }

  private async performAuth(socket: WebSocketLike): Promise<void> {
    this.setStatus('authenticating');

    let token: string;
    try {
      token = await this.getToken();
    } catch (err) {
      const authErr = new TransportError('AUTH_FAILED', 'Failed to obtain authentication token', false, {
        cause: err,
      });
      this.emitError(authErr);
      this.setStatus('error');
      this.rejectPendingConnect(authErr);
      try {
        socket.close(4001, 'Auth token unavailable');
      } catch {
        // Ignore
      }
      return;
    }

    if (this.ws !== socket || this.manuallyClosed) return;

    this.authTimer = setTimeout(() => {
      if (this.ws !== socket) return;
      const timeoutErr = new TransportError('AUTH_FAILED', 'Server authentication timed out', true);
      this.emitError(timeoutErr);
      try {
        socket.close(4008, 'Auth timeout');
      } catch {
        // Ignore
      }
    }, this.authTimeoutMs);

    this.sendWire({ type: 'auth', token });
  }

  private async handleRawMessage(event: unknown): Promise<void> {
    let rawText: string;
    try {
      const data =
        typeof event === 'object' && event !== null && 'data' in event
          ? (event as { data: unknown }).data
          : event;

      if (typeof data === 'string') {
        rawText = data;
      } else if (data instanceof ArrayBuffer) {
        rawText = new TextDecoder().decode(new Uint8Array(data));
      } else if (ArrayBuffer.isView(data)) {
        rawText = new TextDecoder().decode(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
      } else if (typeof Blob !== 'undefined' && data instanceof Blob) {
        rawText = await data.text();
      } else {
        throw new ValidationError('INVALID_ENVELOPE', 'Unsupported WebSocket message payload type');
      }
    } catch (err) {
      this.emitError(
        err instanceof ValidationError
          ? err
          : new ValidationError('INVALID_ENVELOPE', 'Failed to decode incoming WebSocket frame'),
      );
      return;
    }

    let msg: ServerWireMessage;
    try {
      msg = parseServerWireMessage(rawText, this.maxPayloadBytes);
    } catch (err) {
      this.emitError(
        err instanceof ValidationError
          ? err
          : new ValidationError('INVALID_ENVELOPE', 'Invalid server wire message'),
      );
      return;
    }

    switch (msg.type) {
      case 'auth:ok': {
        if (this.authTimer) {
          clearTimeout(this.authTimer);
          this.authTimer = null;
        }
        this.reconnectAttempts = 0;
        this.setStatus('connected');
        this.startHeartbeat();
        this.resolvePendingConnect();
        void this.rejoinDesiredRooms();
        break;
      }
      case 'room:joined': {
        this.confirmedRooms.add(msg.roomId);
        const pending = this.pendingJoins.get(msg.roomId);
        if (pending) {
          clearTimeout(pending.timer);
          this.pendingJoins.delete(msg.roomId);
          pending.resolve();
        }
        for (const cb of this.listeners) {
          cb.onRoomJoined?.(msg.roomId, msg.peers);
        }
        this.flushOutboundQueueForRoom(msg.roomId);
        break;
      }
      case 'room:left': {
        this.confirmedRooms.delete(msg.roomId);
        break;
      }
      case 'peer:joined': {
        for (const cb of this.listeners) {
          cb.onPeerJoined?.(msg.roomId, msg.peerId);
        }
        break;
      }
      case 'peer:left': {
        for (const cb of this.listeners) {
          cb.onPeerLeft?.(msg.roomId, msg.peerId);
        }
        break;
      }
      case 'sync': {
        if (this.isDuplicateMsg(msg.envelope)) {
          return;
        }
        for (const cb of this.listeners) {
          cb.onEnvelope(msg.envelope);
        }
        break;
      }
      case 'pong': {
        if (this.heartbeatTimeoutTimer) {
          clearTimeout(this.heartbeatTimeoutTimer);
          this.heartbeatTimeoutTimer = null;
        }
        break;
      }
      case 'ack': {
        break;
      }
      case 'error': {
        const mapped = this.mapServerError(msg);
        if (msg.roomId && this.pendingJoins.has(msg.roomId)) {
          const pending = this.pendingJoins.get(msg.roomId)!;
          clearTimeout(pending.timer);
          this.pendingJoins.delete(msg.roomId);
          this.desiredRooms.delete(msg.roomId);
          pending.reject(mapped);
        }
        if (mapped.code === 'AUTH_FAILED') {
          this.rejectPendingConnect(mapped);
        }
        this.emitError(mapped);
        break;
      }
    }
  }

  private mapServerError(msg: Extract<ServerWireMessage, { type: 'error' }>): TransportError {
    if (msg.code === 'AUTH_FAILED') {
      return new TransportError('AUTH_FAILED', msg.message, false);
    }
    if (msg.code === 'UNAUTHORIZED_ROOM') {
      return new TransportError('UNAUTHORIZED_ROOM', msg.message, false);
    }
    return new TransportError('SEND_FAILED', msg.message, true);
  }

  private isDuplicateMsg(envelope: EncryptedEnvelope): boolean {
    const key = `${envelope.roomId}\u0000${envelope.senderId}\u0000${envelope.msgId}`;
    if (this.seenMsgIds.has(key)) {
      return true;
    }
    this.seenMsgIds.set(key, Date.now());
    while (this.seenMsgIds.size > this.maxDedupCacheSize) {
      const oldest = this.seenMsgIds.keys().next().value;
      if (oldest === undefined) break;
      this.seenMsgIds.delete(oldest);
    }
    return false;
  }

  private async rejoinDesiredRooms(): Promise<void> {
    for (const roomId of this.desiredRooms) {
      if (this.status !== 'connected') break;
      try {
        await this.sendJoinAndWait(roomId);
      } catch (err) {
        this.emitError(
          err instanceof TransportError
            ? err
            : new TransportError('UNAUTHORIZED_ROOM', `Failed to rejoin room ${roomId}`),
        );
      }
    }
  }

  private sendJoinAndWait(roomId: string): Promise<void> {
    const existing = this.pendingJoins.get(roomId);
    if (existing) {
      clearTimeout(existing.timer);
      this.pendingJoins.delete(roomId);
      existing.reject(new TransportError('CONNECTION_FAILED', 'Superseded by newer join request'));
    }

    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingJoins.delete(roomId);
        reject(new TransportError('CONNECTION_FAILED', `Timed out joining room ${roomId}`));
      }, this.authTimeoutMs);

      this.pendingJoins.set(roomId, { resolve, reject, timer });
      this.sendWire({ type: 'join', roomId });
    });
  }

  private flushOutboundQueueForRoom(roomId: string): void {
    if (this.status !== 'connected' || this.ws?.readyState !== WS_OPEN) return;
    const remaining: EncryptedEnvelope[] = [];
    for (const env of this.outboundQueue) {
      if (env.roomId === roomId) {
        this.sendWire({ type: 'sync', envelope: env });
      } else {
        remaining.push(env);
      }
    }
    this.outboundQueue.length = 0;
    this.outboundQueue.push(...remaining);
  }

  private sendWire(msg: ClientWireMessage): void {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      throw new TransportError('DISCONNECTED', 'WebSocket is not open');
    }
    this.ws.send(JSON.stringify(msg));
  }

  private startHeartbeat(): void {
    if (this.heartbeatIntervalMs <= 0) return;
    this.heartbeatTimer = setInterval(() => {
      if (!this.ws || this.ws.readyState !== WS_OPEN || this.status !== 'connected') return;
      try {
        this.sendWire({ type: 'ping', ts: Date.now() });
      } catch {
        return;
      }
      if (this.heartbeatTimeoutTimer) {
        clearTimeout(this.heartbeatTimeoutTimer);
      }
      this.heartbeatTimeoutTimer = setTimeout(() => {
        this.logger?.warn('WebSocket heartbeat timed out; closing socket to trigger reconnect');
        try {
          this.ws?.close(4000, 'Heartbeat timeout');
        } catch {
          // Ignore
        }
      }, this.heartbeatTimeoutMs);
    }, this.heartbeatIntervalMs);
  }

  private handleConnectionFailure(error: TransportError, wasConnectedOrReconnecting: boolean): void {
    if (!this.reconnectConfig.enabled || this.manuallyClosed) {
      this.emitError(error);
      this.setStatus('error');
      this.rejectPendingConnect(error);
      return;
    }

    // If initial connect fails and caller awaits connect(), still schedule or reject depending on attempts
    if (!wasConnectedOrReconnecting && this.connectReject) {
      this.emitError(error);
      this.setStatus('error');
      this.rejectPendingConnect(error);
      return;
    }

    if (this.reconnectAttempts >= this.reconnectConfig.maxAttempts) {
      const exhausted = new TransportError(
        'CONNECTION_FAILED',
        `Exceeded maximum reconnect attempts (${this.reconnectConfig.maxAttempts})`,
        false,
        { cause: error },
      );
      this.emitError(exhausted);
      this.setStatus('error');
      return;
    }

    const baseDelay = Math.min(
      this.reconnectConfig.initialDelayMs *
        Math.pow(this.reconnectConfig.backoffFactor, this.reconnectAttempts),
      this.reconnectConfig.maxDelayMs,
    );
    const jitter = Math.floor(Math.random() * Math.min(250, baseDelay * 0.25));
    const delayMs = baseDelay + jitter;
    this.reconnectAttempts += 1;

    this.setStatus('reconnecting');
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.manuallyClosed) {
        this.openSocket(true);
      }
    }, delayMs);
  }

  private resolvePendingConnect(): void {
    if (this.connectResolve) {
      this.connectResolve();
      this.connectResolve = null;
      this.connectReject = null;
    }
  }

  private rejectPendingConnect(err: Error): void {
    if (this.connectReject) {
      this.connectReject(err);
      this.connectResolve = null;
      this.connectReject = null;
    }
  }

  private clearTimers(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.heartbeatTimeoutTimer) {
      clearTimeout(this.heartbeatTimeoutTimer);
      this.heartbeatTimeoutTimer = null;
    }
    if (this.authTimer) {
      clearTimeout(this.authTimer);
      this.authTimer = null;
    }
  }

  private setStatus(status: ConnectionStatus): void {
    if (this.status === status) return;
    this.status = status;
    for (const cb of this.listeners) {
      cb.onStatus(status);
    }
  }

  private emitError(err: TransportError | ValidationError): void {
    for (const cb of this.listeners) {
      cb.onError(err);
    }
  }
}
