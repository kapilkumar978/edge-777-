import { TransportError } from './errors.js';
import { validateRoomId, validateSenderId } from './protocol.js';
import { E2eeSyncRoom } from './room.js';
import type {
  ConnectionStatus,
  EncryptedEnvelope,
  ErrorHandler,
  KeyDerivationOptions,
  ReplayProtectionOptions,
  RoomKeyConfig,
  SafeLogger,
  StateHandler,
  StatusHandler,
  SyncTransport,
} from './types.js';

export interface E2eeSyncClientOptions {
  /** Local sender/user identifier. Must match authenticated userId when using server auth. */
  senderId: string;
  /** Transport instance shared across rooms joined by this client. */
  transport: SyncTransport;
  /** Default PBKDF2 derivation options applied to joined rooms unless overridden. */
  keyDerivation?: KeyDerivationOptions;
  /** Default replay protection options applied to joined rooms unless overridden. */
  replayProtection?: ReplayProtectionOptions;
  /** Max payload size in bytes. */
  maxPayloadBytes?: number;
  /** Optional safe logger. */
  logger?: SafeLogger;
}

export interface JoinRoomConfig<T = unknown> extends RoomKeyConfig {
  replayProtection?: ReplayProtectionOptions;
  validateState?: (value: unknown) => value is T;
}

/**
 * Multi-room End-to-End Encrypted synchronization client sharing a single transport.
 */
export class E2eeSyncClient {
  public readonly senderId: string;
  private readonly transport: SyncTransport;
  private readonly defaultKeyDerivation?: KeyDerivationOptions;
  private readonly defaultReplayProtection?: ReplayProtectionOptions;
  private readonly maxPayloadBytes?: number;
  private readonly logger?: SafeLogger;

  private readonly rooms = new Map<string, E2eeSyncRoom<unknown>>();

  constructor(options: E2eeSyncClientOptions) {
    validateSenderId(options.senderId);
    this.senderId = options.senderId;
    this.transport = options.transport;
    this.defaultKeyDerivation = options.keyDerivation;
    this.defaultReplayProtection = options.replayProtection;
    this.maxPayloadBytes = options.maxPayloadBytes;
    this.logger = options.logger;
  }

  public getStatus(): ConnectionStatus {
    return this.transport.getStatus();
  }

  public onStatus(handler: StatusHandler): () => void {
    return this.transport.subscribe({
      onEnvelope: () => {},
      onStatus: handler,
      onError: () => {},
    });
  }

  public onTransportError(handler: ErrorHandler): () => void {
    return this.transport.subscribe({
      onEnvelope: () => {},
      onStatus: () => {},
      onError: handler,
    });
  }

  public async connect(): Promise<void> {
    await this.transport.connect();
  }

  public async joinRoom<T = unknown>(
    roomId: string,
    config: JoinRoomConfig<T>,
  ): Promise<E2eeSyncRoom<T>> {
    validateRoomId(roomId);
    const existing = this.rooms.get(roomId);
    if (existing && existing.isJoined()) {
      return existing as E2eeSyncRoom<T>;
    }

    const room = new E2eeSyncRoom<T>({
      roomId,
      senderId: this.senderId,
      transport: this.transport,
      passphrase: config.passphrase,
      key: config.key,
      keyDerivation: config.keyDerivation ?? this.defaultKeyDerivation,
      replayProtection: config.replayProtection ?? this.defaultReplayProtection,
      maxPayloadBytes: this.maxPayloadBytes,
      logger: this.logger,
      validateState: config.validateState,
    });

    this.rooms.set(roomId, room as E2eeSyncRoom<unknown>);
    try {
      await room.connect();
      return room;
    } catch (err) {
      this.rooms.delete(roomId);
      await room.leave();
      throw err;
    }
  }

  public getRoom<T = unknown>(roomId: string): E2eeSyncRoom<T> | undefined {
    return this.rooms.get(roomId) as E2eeSyncRoom<T> | undefined;
  }

  public async publish<T = unknown>(roomId: string, state: T): Promise<EncryptedEnvelope> {
    const room = this.rooms.get(roomId) as E2eeSyncRoom<T> | undefined;
    if (!room) {
      throw new TransportError('UNAUTHORIZED_ROOM', `Client has not joined room ${roomId}`, false);
    }
    return room.publish(state);
  }

  public onState<T = unknown>(roomId: string, handler: StateHandler<T>): () => void {
    const room = this.rooms.get(roomId) as E2eeSyncRoom<T> | undefined;
    if (!room) {
      throw new TransportError('UNAUTHORIZED_ROOM', `Client has not joined room ${roomId}`, false);
    }
    return room.onState(handler);
  }

  public async leave(roomId: string): Promise<void> {
    const room = this.rooms.get(roomId);
    if (!room) return;
    this.rooms.delete(roomId);
    await room.leave();
  }

  public async disconnect(): Promise<void> {
    const activeRooms = Array.from(this.rooms.values());
    this.rooms.clear();
    await Promise.all(activeRooms.map((r) => r.leave()));
    await this.transport.disconnect();
  }
}
