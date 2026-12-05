import type { E2eeSyncError } from './errors.js';

export const PROTOCOL_VERSION = 1 as const;
export const AES_GCM_IV_BYTES = 12;
export const AES_KEY_BITS = 256;
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const MIN_PBKDF2_ITERATIONS = 100_000;
export const MIN_PASSPHRASE_LENGTH = 8;
export const DEFAULT_MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const DEFAULT_MAX_MESSAGE_AGE_MS = 5 * 60 * 1000; // 5 minutes
export const DEFAULT_MAX_CLOCK_SKEW_MS = 60 * 1000; // 1 minute

export type ConnectionStatus =
  | 'idle'
  | 'connecting'
  | 'authenticating'
  | 'connected'
  | 'reconnecting'
  | 'disconnected'
  | 'error';

export interface EncryptedEnvelope {
  /** Protocol version */
  v: typeof PROTOCOL_VERSION;
  /** Target room identifier */
  roomId: string;
  /** Authenticated sender identifier */
  senderId: string;
  /** Unique random message identifier (UUIDv4 / 128-bit hex) */
  msgId: string;
  /** Strictly increasing per-sender sequence number */
  seq: number;
  /** Unix epoch milliseconds when the message was encrypted */
  timestamp: number;
  /** Base64-encoded 96-bit (12-byte) AES-GCM IV */
  iv: string;
  /** Base64-encoded AES-GCM ciphertext + 128-bit auth tag */
  ciphertext: string;
}

export type ClientWireMessage =
  | {
      type: 'auth';
      token: string;
    }
  | {
      type: 'join';
      roomId: string;
    }
  | {
      type: 'leave';
      roomId: string;
    }
  | {
      type: 'sync';
      envelope: EncryptedEnvelope;
    }
  | {
      type: 'ping';
      ts: number;
    };

export type ServerWireMessage =
  | {
      type: 'auth:ok';
      userId: string;
      rooms?: string[];
    }
  | {
      type: 'room:joined';
      roomId: string;
      peers: string[];
    }
  | {
      type: 'room:left';
      roomId: string;
    }
  | {
      type: 'peer:joined';
      roomId: string;
      peerId: string;
    }
  | {
      type: 'peer:left';
      roomId: string;
      peerId: string;
    }
  | {
      type: 'sync';
      envelope: EncryptedEnvelope;
    }
  | {
      type: 'ack';
      roomId: string;
      msgId: string;
    }
  | {
      type: 'pong';
      ts: number;
    }
  | {
      type: 'error';
      code: string;
      message: string;
      roomId?: string;
    };

export interface StateMetadata {
  roomId: string;
  senderId: string;
  msgId: string;
  seq: number;
  timestamp: number;
}

export type StateHandler<T = unknown> = (state: T, meta: StateMetadata) => void;
export type StatusHandler = (status: ConnectionStatus) => void;
export type ErrorHandler = (error: E2eeSyncError) => void;

export interface SecurityEvent {
  type: 'duplicate_dropped' | 'replay_rejected' | 'decryption_failed' | 'invalid_envelope';
  roomId: string;
  senderId?: string;
  msgId?: string;
  reason: string;
  timestamp: number;
}

export type SecurityEventHandler = (event: SecurityEvent) => void;

export interface SafeLogger {
  warn(message: string, meta?: Record<string, string | number | boolean>): void;
  error(message: string, meta?: Record<string, string | number | boolean>): void;
}

export interface KeyDerivationOptions {
  /** Explicit salt (minimum 16 bytes when Uint8Array, or non-empty string). Defaults to room-scoped SHA-256 salt. */
  salt?: Uint8Array | string;
  /** PBKDF2-SHA256 iteration count (default 600,000, minimum 100,000). */
  iterations?: number;
}

export interface ReplayProtectionOptions {
  /** Maximum accepted message age in ms (default 300,000 ms). */
  maxMessageAgeMs?: number;
  /** Maximum accepted future clock skew in ms (default 60,000 ms). */
  maxClockSkewMs?: number;
  /** Out-of-order sliding sequence window size per sender (default 64). */
  sequenceWindowSize?: number;
  /** Maximum seen message IDs retained for deduplication (default 10,000). */
  maxSeenIds?: number;
}

export interface RoomKeyConfig {
  /** Passphrase used with PBKDF2-SHA256 to derive the 256-bit room key. */
  passphrase?: string;
  /** Pre-derived or imported non-extractable AES-GCM CryptoKey. */
  key?: CryptoKey;
  /** Optional PBKDF2 key derivation settings. */
  keyDerivation?: KeyDerivationOptions;
}

export interface SyncRoomOptions<T = unknown> extends RoomKeyConfig {
  /** Unique room identifier. */
  roomId: string;
  /** Local sender/user identifier. Must match authenticated token userId when using server auth. */
  senderId: string;
  /** Transport instance (WebSocketTransport for production, LocalBusTransport for dev/testing). */
  transport: SyncTransport;
  /** Replay protection settings. */
  replayProtection?: ReplayProtectionOptions;
  /** Maximum ciphertext payload size in bytes (default 1 MiB). */
  maxPayloadBytes?: number;
  /** Optional safe logger (never receives plaintext or secrets). */
  logger?: SafeLogger;
  /** Optional runtime validator for decrypted state payloads. */
  validateState?: (value: unknown) => value is T;
}

export interface TransportCallbacks {
  onEnvelope: (envelope: EncryptedEnvelope) => void;
  onStatus: (status: ConnectionStatus) => void;
  onError: (error: E2eeSyncError) => void;
  onPeerJoined?: (roomId: string, peerId: string) => void;
  onPeerLeft?: (roomId: string, peerId: string) => void;
  onRoomJoined?: (roomId: string, peers: string[]) => void;
}

export interface SyncTransport {
  readonly name: string;
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  joinRoom(roomId: string): Promise<void>;
  leaveRoom(roomId: string): Promise<void>;
  sendEnvelope(envelope: EncryptedEnvelope): Promise<void>;
  getStatus(): ConnectionStatus;
  subscribe(callbacks: TransportCallbacks): () => void;
}

export interface RoomStats {
  publishedCount: number;
  receivedCount: number;
  duplicatesDropped: number;
  replaysRejected: number;
  decryptionFailures: number;
  invalidEnvelopes: number;
}
