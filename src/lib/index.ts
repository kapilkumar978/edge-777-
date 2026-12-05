export { E2eeSyncClient } from './client.js';
export type { E2eeSyncClientOptions, JoinRoomConfig } from './client.js';

export { E2eeSyncRoom } from './room.js';

export {
  decryptState,
  deriveRoomKey,
  deriveRoomSalt,
  encryptState,
  generateSalt,
  getWebCrypto,
  importRawAes256Key,
  validateCryptoKey,
} from './crypto.js';
export type { DecryptResult, EncryptParams } from './crypto.js';

export { ReplayGuard } from './replay.js';

export { LocalBus, LocalBusTransport } from './local-bus.js';
export type { LocalBusOptions } from './local-bus.js';

export { WebSocketTransport } from './ws-transport.js';
export type {
  ReconnectOptions,
  WebSocketFactory,
  WebSocketLike,
  WebSocketTransportOptions,
} from './ws-transport.js';

export {
  base64ToBytes,
  buildAadBytes,
  bytesToBase64,
  generateMessageId,
  parseClientWireMessage,
  parseServerWireMessage,
  validateEncryptedEnvelope,
  validateRoomId,
  validateSenderId,
} from './protocol.js';

export {
  CryptoError,
  E2eeSyncError,
  ReplayError,
  TransportError,
  ValidationError,
} from './errors.js';
export type { E2eeErrorCode } from './errors.js';

export {
  AES_GCM_IV_BYTES,
  AES_KEY_BITS,
  DEFAULT_MAX_CLOCK_SKEW_MS,
  DEFAULT_MAX_MESSAGE_AGE_MS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  DEFAULT_PBKDF2_ITERATIONS,
  MIN_PASSPHRASE_LENGTH,
  MIN_PBKDF2_ITERATIONS,
  PROTOCOL_VERSION,
} from './types.js';

export type {
  ClientWireMessage,
  ConnectionStatus,
  EncryptedEnvelope,
  ErrorHandler,
  KeyDerivationOptions,
  ReplayProtectionOptions,
  RoomKeyConfig,
  RoomStats,
  SafeLogger,
  SecurityEvent,
  SecurityEventHandler,
  ServerWireMessage,
  StateHandler,
  StateMetadata,
  StatusHandler,
  SyncRoomOptions,
  SyncTransport,
  TransportCallbacks,
} from './types.js';
