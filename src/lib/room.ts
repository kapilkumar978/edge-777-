import { decryptState, deriveRoomKey, encryptState, validateCryptoKey } from './crypto.js';
import { E2eeSyncError, ReplayError, TransportError, ValidationError } from './errors.js';
import { validateEncryptedEnvelope, validateRoomId, validateSenderId } from './protocol.js';
import { ReplayGuard } from './replay.js';
import type {
  ConnectionStatus,
  EncryptedEnvelope,
  ErrorHandler,
  RoomStats,
  SafeLogger,
  SecurityEvent,
  SecurityEventHandler,
  StateHandler,
  StatusHandler,
  SyncRoomOptions,
  SyncTransport,
} from './types.js';

export class E2eeSyncRoom<T = unknown> {
  public readonly roomId: string;
  public readonly senderId: string;

  private readonly transport: SyncTransport;
  private readonly options: SyncRoomOptions<T>;
  private readonly replayGuard: ReplayGuard;
  private readonly logger?: SafeLogger;
  private readonly maxPayloadBytes?: number;
  private readonly validateState?: (value: unknown) => value is T;

  private key: CryptoKey | null = null;
  private keyPromise: Promise<CryptoKey> | null = null;
  private unsubscribeTransport: (() => void) | null = null;

  private seq = 0;
  private joined = false;
  private left = false;

  private readonly stateHandlers = new Set<StateHandler<T>>();
  private readonly statusHandlers = new Set<StatusHandler>();
  private readonly errorHandlers = new Set<ErrorHandler>();
  private readonly securityHandlers = new Set<SecurityEventHandler>();

  private readonly stats: RoomStats = {
    publishedCount: 0,
    receivedCount: 0,
    duplicatesDropped: 0,
    replaysRejected: 0,
    decryptionFailures: 0,
    invalidEnvelopes: 0,
  };

  constructor(options: SyncRoomOptions<T>) {
    validateRoomId(options.roomId);
    validateSenderId(options.senderId);

    if (!options.key && !options.passphrase) {
      throw new ValidationError(
        'INVALID_ENVELOPE',
        'Either a passphrase or a pre-derived CryptoKey must be provided',
        false,
      );
    }

    if (options.key) {
      validateCryptoKey(options.key);
      this.key = options.key;
    }

    this.roomId = options.roomId;
    this.senderId = options.senderId;
    this.transport = options.transport;
    this.options = options;
    this.replayGuard = new ReplayGuard(options.replayProtection);
    this.logger = options.logger;
    this.maxPayloadBytes = options.maxPayloadBytes;
    this.validateState = options.validateState;
  }

  public getStatus(): ConnectionStatus {
    return this.transport.getStatus();
  }

  public getStats(): RoomStats {
    return { ...this.stats };
  }

  public isJoined(): boolean {
    return this.joined && !this.left;
  }

  public onState(handler: StateHandler<T>): () => void {
    this.stateHandlers.add(handler);
    return () => {
      this.stateHandlers.delete(handler);
    };
  }

  public onStatus(handler: StatusHandler): () => void {
    this.statusHandlers.add(handler);
    return () => {
      this.statusHandlers.delete(handler);
    };
  }

  public onError(handler: ErrorHandler): () => void {
    this.errorHandlers.add(handler);
    return () => {
      this.errorHandlers.delete(handler);
    };
  }

  public onSecurityEvent(handler: SecurityEventHandler): () => void {
    this.securityHandlers.add(handler);
    return () => {
      this.securityHandlers.delete(handler);
    };
  }

  /**
   * Derives/validates the room encryption key, connects the transport if needed, and joins the room.
   */
  public async connect(): Promise<void> {
    if (this.left) {
      throw new TransportError('ROOM_CLOSED', 'Cannot connect a room that has already been left', false);
    }

    await this.ensureKey();

    if (!this.unsubscribeTransport) {
      this.unsubscribeTransport = this.transport.subscribe({
        onEnvelope: (envelope) => {
          void this.handleIncomingEnvelope(envelope);
        },
        onStatus: (status) => {
          for (const handler of this.statusHandlers) {
            handler(status);
          }
        },
        onError: (err) => {
          this.emitError(err);
        },
      });
    }

    if (this.transport.getStatus() !== 'connected') {
      await this.transport.connect();
    }

    await this.transport.joinRoom(this.roomId);
    this.joined = true;
  }

  /**
   * Encrypts `state` using AES-256-GCM (unique 96-bit IV + AAD) and publishes it to the room.
   */
  public async publish(state: T): Promise<EncryptedEnvelope> {
    if (this.left) {
      throw new TransportError('ROOM_CLOSED', 'Cannot publish after leaving the room', false);
    }
    if (!this.joined) {
      throw new TransportError('DISCONNECTED', 'Must connect and join room before publishing', true);
    }

    const key = await this.ensureKey();
    const nextSeq = ++this.seq;

    const envelope = await encryptState({
      key,
      roomId: this.roomId,
      senderId: this.senderId,
      seq: nextSeq,
      state,
      maxPayloadBytes: this.maxPayloadBytes,
    });

    await this.transport.sendEnvelope(envelope);
    this.stats.publishedCount += 1;
    return envelope;
  }

  /**
   * Leaves the room, unsubscribes transport listeners, and clears key/replay state from memory.
   */
  public async leave(): Promise<void> {
    if (this.left) return;
    this.left = true;
    this.joined = false;

    try {
      await this.transport.leaveRoom(this.roomId);
    } catch {
      // Ignore transport close errors during cleanup
    }

    if (this.unsubscribeTransport) {
      this.unsubscribeTransport();
      this.unsubscribeTransport = null;
    }

    this.key = null;
    this.keyPromise = null;
    this.replayGuard.reset();
    this.stateHandlers.clear();
    this.statusHandlers.clear();
    this.errorHandlers.clear();
    this.securityHandlers.clear();
  }

  /**
   * Processes a single incoming encrypted envelope.
   * Exposed publicly as `receiveEnvelope` for deterministic unit testing of replay/tamper scenarios.
   */
  public async receiveEnvelope(rawEnvelope: unknown): Promise<boolean> {
    return this.handleIncomingEnvelope(rawEnvelope);
  }

  private async ensureKey(): Promise<CryptoKey> {
    if (this.key) return this.key;
    if (this.keyPromise) return this.keyPromise;

    if (!this.options.passphrase) {
      throw new TransportError('ROOM_CLOSED', 'Room encryption key is no longer available', false);
    }

    this.keyPromise = deriveRoomKey(
      this.options.passphrase,
      this.roomId,
      this.options.keyDerivation,
    ).then((derived) => {
      this.key = derived;
      return derived;
    });

    try {
      return await this.keyPromise;
    } catch (err) {
      this.keyPromise = null;
      throw err;
    }
  }

  private async handleIncomingEnvelope(rawEnvelope: unknown): Promise<boolean> {
    if (this.left) return false;

    let envelope: EncryptedEnvelope;
    try {
      envelope = validateEncryptedEnvelope(rawEnvelope, this.maxPayloadBytes);
    } catch (err) {
      this.stats.invalidEnvelopes += 1;
      const validationErr =
        err instanceof ValidationError
          ? err
          : new ValidationError('INVALID_ENVELOPE', 'Rejected malformed incoming envelope');
      this.emitSecurityEvent({
        type: 'invalid_envelope',
        roomId: this.roomId,
        reason: validationErr.message,
        timestamp: Date.now(),
      });
      this.emitError(validationErr);
      return false;
    }

    if (envelope.roomId !== this.roomId) {
      return false;
    }

    // Ignore self-echoed messages safely
    if (envelope.senderId === this.senderId) {
      return false;
    }

    // Check duplicate & replay candidate BEFORE decryption (without mutating state yet)
    try {
      this.replayGuard.verifyCandidate(envelope);
    } catch (err) {
      if (err instanceof ReplayError) {
        if (err.code === 'DUPLICATE_MESSAGE') {
          this.stats.duplicatesDropped += 1;
          this.emitSecurityEvent({
            type: 'duplicate_dropped',
            roomId: this.roomId,
            senderId: envelope.senderId,
            msgId: envelope.msgId,
            reason: err.message,
            timestamp: Date.now(),
          });
          return false;
        }
        this.stats.replaysRejected += 1;
        this.emitSecurityEvent({
          type: 'replay_rejected',
          roomId: this.roomId,
          senderId: envelope.senderId,
          msgId: envelope.msgId,
          reason: err.message,
          timestamp: Date.now(),
        });
        this.emitError(err);
        return false;
      }
      throw err;
    }

    let key: CryptoKey;
    try {
      key = await this.ensureKey();
    } catch (err) {
      this.emitError(
        err instanceof E2eeSyncError
          ? err
          : new TransportError('ROOM_CLOSED', 'Room key unavailable for decryption'),
      );
      return false;
    }

    try {
      const { state, meta } = await decryptState<T>(envelope, key, {
        maxPayloadBytes: this.maxPayloadBytes,
      });

      if (this.validateState && !this.validateState(state)) {
        throw new ValidationError('INVALID_ENVELOPE', 'Decrypted state failed schema validation');
      }

      // Commit replay window & msgId ONLY after GCM authentication tag passes
      this.replayGuard.commit(envelope);
      this.stats.receivedCount += 1;

      for (const handler of this.stateHandlers) {
        handler(state, meta);
      }
      return true;
    } catch (err) {
      if (err instanceof ValidationError) {
        this.stats.invalidEnvelopes += 1;
        this.emitSecurityEvent({
          type: 'invalid_envelope',
          roomId: this.roomId,
          senderId: envelope.senderId,
          msgId: envelope.msgId,
          reason: err.message,
          timestamp: Date.now(),
        });
        this.emitError(err);
        return false;
      }

      this.stats.decryptionFailures += 1;
      const syncErr =
        err instanceof E2eeSyncError
          ? err
          : new TransportError('SEND_FAILED', 'Unexpected decryption error');
      this.emitSecurityEvent({
        type: 'decryption_failed',
        roomId: this.roomId,
        senderId: envelope.senderId,
        msgId: envelope.msgId,
        reason: syncErr.message,
        timestamp: Date.now(),
      });
      this.emitError(syncErr);
      return false;
    }
  }

  private emitError(error: E2eeSyncError): void {
    this.logger?.error(error.message, {
      code: error.code,
      roomId: this.roomId,
    });
    for (const handler of this.errorHandlers) {
      handler(error);
    }
  }

  private emitSecurityEvent(event: SecurityEvent): void {
    for (const handler of this.securityHandlers) {
      handler(event);
    }
  }
}
