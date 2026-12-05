export type E2eeErrorCode =
  | 'CRYPTO_UNAVAILABLE'
  | 'INVALID_KEY'
  | 'WEAK_PASSPHRASE'
  | 'WEAK_ITERATIONS'
  | 'INVALID_SALT'
  | 'ENCRYPTION_FAILED'
  | 'DECRYPTION_FAILED'
  | 'INVALID_ENVELOPE'
  | 'INVALID_ROOM_ID'
  | 'INVALID_SENDER_ID'
  | 'PAYLOAD_TOO_LARGE'
  | 'REPLAY_DETECTED'
  | 'MESSAGE_EXPIRED'
  | 'DUPLICATE_MESSAGE'
  | 'CONNECTION_FAILED'
  | 'AUTH_FAILED'
  | 'UNAUTHORIZED_ROOM'
  | 'DISCONNECTED'
  | 'SEND_FAILED'
  | 'ROOM_CLOSED'
  | 'PRODUCTION_DISABLED';

export class E2eeSyncError extends Error {
  public readonly code: E2eeErrorCode;
  public readonly recoverable: boolean;

  constructor(
    code: E2eeErrorCode,
    message: string,
    recoverable = false,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = 'E2eeSyncError';
    this.code = code;
    this.recoverable = recoverable;
  }
}

export class CryptoError extends E2eeSyncError {
  constructor(
    code:
      | 'CRYPTO_UNAVAILABLE'
      | 'INVALID_KEY'
      | 'WEAK_PASSPHRASE'
      | 'WEAK_ITERATIONS'
      | 'INVALID_SALT'
      | 'ENCRYPTION_FAILED'
      | 'DECRYPTION_FAILED',
    message: string,
    recoverable = false,
    options?: ErrorOptions,
  ) {
    super(code, message, recoverable, options);
    this.name = 'CryptoError';
  }
}

export class ValidationError extends E2eeSyncError {
  constructor(
    code:
      | 'INVALID_ENVELOPE'
      | 'INVALID_ROOM_ID'
      | 'INVALID_SENDER_ID'
      | 'PAYLOAD_TOO_LARGE',
    message: string,
    recoverable = true,
    options?: ErrorOptions,
  ) {
    super(code, message, recoverable, options);
    this.name = 'ValidationError';
  }
}

export class ReplayError extends E2eeSyncError {
  constructor(
    code: 'REPLAY_DETECTED' | 'MESSAGE_EXPIRED' | 'DUPLICATE_MESSAGE',
    message: string,
    recoverable = true,
  ) {
    super(code, message, recoverable);
    this.name = 'ReplayError';
  }
}

export class TransportError extends E2eeSyncError {
  constructor(
    code:
      | 'CONNECTION_FAILED'
      | 'AUTH_FAILED'
      | 'UNAUTHORIZED_ROOM'
      | 'DISCONNECTED'
      | 'SEND_FAILED'
      | 'ROOM_CLOSED'
      | 'PRODUCTION_DISABLED',
    message: string,
    recoverable = true,
    options?: ErrorOptions,
  ) {
    super(code, message, recoverable, options);
    this.name = 'TransportError';
  }
}
