import { CryptoError, ValidationError } from './errors.js';
import {
  base64ToBytes,
  buildAadBytes,
  bytesToBase64,
  bytesToUtf8,
  generateMessageId,
  utf8ToBytes,
  validateEncryptedEnvelope,
  validateRoomId,
  validateSenderId,
} from './protocol.js';
import {
  AES_GCM_IV_BYTES,
  AES_KEY_BITS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  DEFAULT_PBKDF2_ITERATIONS,
  MIN_PASSPHRASE_LENGTH,
  MIN_PBKDF2_ITERATIONS,
  PROTOCOL_VERSION,
  type EncryptedEnvelope,
  type KeyDerivationOptions,
  type StateMetadata,
} from './types.js';

export function getWebCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
    throw new CryptoError(
      'CRYPTO_UNAVAILABLE',
      'Web Crypto API (crypto.subtle & crypto.getRandomValues) is required',
      false,
    );
  }
  return c;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function zeroize(bytes: Uint8Array): void {
  bytes.fill(0);
}

/**
 * Generates a cryptographically random salt (default 16 bytes / 128 bits).
 */
export function generateSalt(byteLength = 16): Uint8Array {
  if (!Number.isInteger(byteLength) || byteLength < 16) {
    throw new CryptoError('INVALID_SALT', 'Salt length must be at least 16 bytes', false);
  }
  const cryptoApi = getWebCrypto();
  const salt = new Uint8Array(byteLength);
  cryptoApi.getRandomValues(salt);
  return salt;
}

/**
 * Derives a deterministic, domain-separated 32-byte salt from a roomId when peers
 * share only a passphrase and roomId without an out-of-band salt exchange.
 */
export async function deriveRoomSalt(roomId: string): Promise<Uint8Array> {
  validateRoomId(roomId);
  const cryptoApi = getWebCrypto();
  const domainInput = utf8ToBytes(`edge-e2ee-sync:v1:room-salt:${roomId}`);
  const digest = await cryptoApi.subtle.digest('SHA-256', toArrayBuffer(domainInput));
  return new Uint8Array(digest);
}

/**
 * Derives a non-extractable AES-256-GCM CryptoKey from a passphrase using PBKDF2-SHA256.
 */
export async function deriveRoomKey(
  passphrase: string,
  roomId: string,
  options: KeyDerivationOptions = {},
): Promise<CryptoKey> {
  validateRoomId(roomId);

  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new CryptoError(
      'WEAK_PASSPHRASE',
      `Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`,
      false,
    );
  }

  const iterations = options.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS) {
    throw new CryptoError(
      'WEAK_ITERATIONS',
      `PBKDF2 iterations must be an integer >= ${MIN_PBKDF2_ITERATIONS}`,
      false,
    );
  }

  let saltBytes: Uint8Array;
  if (options.salt === undefined) {
    saltBytes = await deriveRoomSalt(roomId);
  } else if (typeof options.salt === 'string') {
    if (options.salt.length < 8) {
      throw new CryptoError('INVALID_SALT', 'String salt must be at least 8 characters', false);
    }
    saltBytes = utf8ToBytes(`edge-e2ee-sync:v1:custom-salt:${options.salt}`);
  } else if (options.salt instanceof Uint8Array) {
    if (options.salt.byteLength < 16) {
      throw new CryptoError('INVALID_SALT', 'Binary salt must be at least 16 bytes', false);
    }
    saltBytes = options.salt;
  } else {
    throw new CryptoError('INVALID_SALT', 'Invalid salt format', false);
  }

  const cryptoApi = getWebCrypto();
  const passphraseBytes = utf8ToBytes(passphrase);

  try {
    const baseKey = await cryptoApi.subtle.importKey(
      'raw',
      toArrayBuffer(passphraseBytes),
      'PBKDF2',
      false,
      ['deriveKey'],
    );

    return await cryptoApi.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: toArrayBuffer(saltBytes),
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      {
        name: 'AES-GCM',
        length: AES_KEY_BITS,
      },
      false, // Non-extractable: key bytes can never be exported or transmitted
      ['encrypt', 'decrypt'],
    );
  } catch (err) {
    if (err instanceof CryptoError) throw err;
    throw new CryptoError('INVALID_KEY', 'Failed to derive AES-256-GCM key', false, { cause: err });
  } finally {
    zeroize(passphraseBytes);
  }
}

/**
 * Imports a 32-byte (256-bit) raw symmetric key as a non-extractable AES-256-GCM CryptoKey
 * and zeroes out the caller's input buffer if requested.
 */
export async function importRawAes256Key(
  rawKey: Uint8Array,
  zeroizeInput = true,
): Promise<CryptoKey> {
  if (!(rawKey instanceof Uint8Array) || rawKey.byteLength !== 32) {
    throw new CryptoError('INVALID_KEY', 'AES-256 key must be exactly 32 bytes', false);
  }
  const cryptoApi = getWebCrypto();
  try {
    return await cryptoApi.subtle.importKey(
      'raw',
      toArrayBuffer(rawKey),
      { name: 'AES-GCM', length: AES_KEY_BITS },
      false,
      ['encrypt', 'decrypt'],
    );
  } catch (err) {
    throw new CryptoError('INVALID_KEY', 'Failed to import AES-256-GCM key', false, { cause: err });
  } finally {
    if (zeroizeInput) {
      zeroize(rawKey);
    }
  }
}

export function validateCryptoKey(key: unknown): asserts key is CryptoKey {
  if (
    !key ||
    typeof key !== 'object' ||
    !('type' in key) ||
    !('algorithm' in key) ||
    !('usages' in key)
  ) {
    throw new CryptoError('INVALID_KEY', 'Provided key is not a valid Web Crypto CryptoKey', false);
  }
  const cryptoKey = key as CryptoKey;
  if (cryptoKey.type !== 'secret') {
    throw new CryptoError('INVALID_KEY', 'Key must be a symmetric secret CryptoKey', false);
  }
  const alg = cryptoKey.algorithm as AesKeyAlgorithm;
  if (alg.name !== 'AES-GCM' || alg.length !== AES_KEY_BITS) {
    throw new CryptoError('INVALID_KEY', 'Key must be an AES-256-GCM key', false);
  }
  if (!cryptoKey.usages.includes('encrypt') || !cryptoKey.usages.includes('decrypt')) {
    throw new CryptoError('INVALID_KEY', 'Key must permit encrypt and decrypt usages', false);
  }
}

export interface EncryptParams {
  key: CryptoKey;
  roomId: string;
  senderId: string;
  seq: number;
  state: unknown;
  timestamp?: number;
  msgId?: string;
  maxPayloadBytes?: number;
}

/**
 * Encrypts JSON-serializable state using AES-256-GCM with a unique random 96-bit IV
 * and AAD binding protocol version, roomId, senderId, msgId, seq, and timestamp.
 */
export async function encryptState(params: EncryptParams): Promise<EncryptedEnvelope> {
  validateCryptoKey(params.key);
  validateRoomId(params.roomId);
  validateSenderId(params.senderId);

  if (!Number.isSafeInteger(params.seq) || params.seq < 1) {
    throw new ValidationError('INVALID_ENVELOPE', 'seq must be a positive safe integer', false);
  }

  let serialized: string;
  try {
    serialized = JSON.stringify(params.state);
  } catch (err) {
    throw new CryptoError('ENCRYPTION_FAILED', 'State must be JSON-serializable', false, {
      cause: err,
    });
  }

  if (serialized === undefined) {
    throw new CryptoError('ENCRYPTION_FAILED', 'Cannot encrypt undefined state', false);
  }

  const plaintextBytes = utf8ToBytes(serialized);
  const maxPayloadBytes = params.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
  if (plaintextBytes.byteLength > maxPayloadBytes) {
    zeroize(plaintextBytes);
    throw new ValidationError(
      'PAYLOAD_TOO_LARGE',
      'Serialized state exceeds maximum allowed payload size',
      false,
    );
  }

  const cryptoApi = getWebCrypto();
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  cryptoApi.getRandomValues(iv);

  const msgId = params.msgId ?? generateMessageId();
  const timestamp = params.timestamp ?? Date.now();
  const aad = buildAadBytes({
    v: PROTOCOL_VERSION,
    roomId: params.roomId,
    senderId: params.senderId,
    msgId,
    seq: params.seq,
    timestamp,
  });

  try {
    const ciphertextBuffer = await cryptoApi.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      params.key,
      toArrayBuffer(plaintextBytes),
    );

    return {
      v: PROTOCOL_VERSION,
      roomId: params.roomId,
      senderId: params.senderId,
      msgId,
      seq: params.seq,
      timestamp,
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    };
  } catch (err) {
    throw new CryptoError('ENCRYPTION_FAILED', 'AES-256-GCM encryption failed', false, {
      cause: err,
    });
  } finally {
    zeroize(plaintextBytes);
  }
}

export interface DecryptResult<T = unknown> {
  state: T;
  meta: StateMetadata;
}

/**
 * Validates and decrypts an EncryptedEnvelope using AES-256-GCM + AAD verification.
 * Never exposes keys or partial plaintext on authentication failure.
 */
export async function decryptState<T = unknown>(
  envelopeInput: unknown,
  key: CryptoKey,
  options: { maxPayloadBytes?: number } = {},
): Promise<DecryptResult<T>> {
  validateCryptoKey(key);
  const envelope = validateEncryptedEnvelope(envelopeInput, options.maxPayloadBytes);

  const cryptoApi = getWebCrypto();
  const iv = base64ToBytes(envelope.iv, 'iv');
  const ciphertext = base64ToBytes(envelope.ciphertext, 'ciphertext');
  const aad = buildAadBytes({
    v: envelope.v,
    roomId: envelope.roomId,
    senderId: envelope.senderId,
    msgId: envelope.msgId,
    seq: envelope.seq,
    timestamp: envelope.timestamp,
  });

  let plaintextBuffer: ArrayBuffer;
  try {
    plaintextBuffer = await cryptoApi.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      key,
      toArrayBuffer(ciphertext),
    );
  } catch {
    throw new CryptoError(
      'DECRYPTION_FAILED',
      'Message authentication or decryption failed (wrong key or tampered envelope)',
      true,
    );
  }

  const plaintextBytes = new Uint8Array(plaintextBuffer);
  try {
    const jsonString = bytesToUtf8(plaintextBytes);
    const parsed = JSON.parse(jsonString) as T;
    return {
      state: parsed,
      meta: {
        roomId: envelope.roomId,
        senderId: envelope.senderId,
        msgId: envelope.msgId,
        seq: envelope.seq,
        timestamp: envelope.timestamp,
      },
    };
  } catch {
    throw new CryptoError(
      'DECRYPTION_FAILED',
      'Decrypted payload is not valid UTF-8 JSON',
      true,
    );
  } finally {
    zeroize(plaintextBytes);
  }
}
