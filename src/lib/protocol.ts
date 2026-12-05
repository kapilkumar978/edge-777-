import { ValidationError } from './errors.js';
import {
  AES_GCM_IV_BYTES,
  DEFAULT_MAX_PAYLOAD_BYTES,
  PROTOCOL_VERSION,
  type ClientWireMessage,
  type EncryptedEnvelope,
  type ServerWireMessage,
} from './types.js';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const IDENTIFIER_PATTERN = /^[a-zA-Z0-9:._-]{1,128}$/;

export function validateRoomId(roomId: unknown): asserts roomId is string {
  if (typeof roomId !== 'string' || !IDENTIFIER_PATTERN.test(roomId)) {
    throw new ValidationError(
      'INVALID_ROOM_ID',
      'roomId must be a 1-128 character string matching [a-zA-Z0-9:._-]',
      false,
    );
  }
}

export function validateSenderId(senderId: unknown): asserts senderId is string {
  if (typeof senderId !== 'string' || !IDENTIFIER_PATTERN.test(senderId)) {
    throw new ValidationError(
      'INVALID_SENDER_ID',
      'senderId must be a 1-128 character string matching [a-zA-Z0-9:._-]',
      false,
    );
  }
}

export function utf8ToBytes(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/**
 * Isomorphic Base64 encoding (works in modern browsers and Node.js without Node Buffer dependency).
 */
export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  }

  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

/**
 * Isomorphic strict Base64 decoding. Throws ValidationError on malformed base64.
 */
export function base64ToBytes(base64: string, fieldName = 'data'): Uint8Array {
  if (typeof base64 !== 'string' || base64.length === 0 || base64.length % 4 !== 0) {
    throw new ValidationError('INVALID_ENVELOPE', `Invalid base64 encoding for ${fieldName}`);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) {
    throw new ValidationError('INVALID_ENVELOPE', `Malformed base64 characters in ${fieldName}`);
  }

  if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
    const buf = Buffer.from(base64, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch (err) {
    throw new ValidationError('INVALID_ENVELOPE', `Failed to decode base64 for ${fieldName}`, true, {
      cause: err,
    });
  }
}

export function estimateBase64DecodedBytes(base64: string): number {
  const padding = base64.endsWith('==') ? 2 : base64.endsWith('=') ? 1 : 0;
  return Math.floor((base64.length * 3) / 4) - padding;
}

/**
 * Generates a cryptographically secure message identifier using Web Crypto.
 */
export function generateMessageId(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === 'function') {
    return c.randomUUID();
  }
  if (c && typeof c.getRandomValues === 'function') {
    const bytes = new Uint8Array(16);
    c.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  throw new ValidationError('INVALID_ENVELOPE', 'Web Crypto API is unavailable for ID generation', false);
}

/**
 * Builds deterministic Additional Authenticated Data (AAD) binding the ciphertext
 * to the unencrypted routing and anti-replay header fields.
 * Any tampering with v, roomId, senderId, msgId, seq, or timestamp causes AES-GCM auth failure.
 */
export function buildAadBytes(meta: {
  v: number;
  roomId: string;
  senderId: string;
  msgId: string;
  seq: number;
  timestamp: number;
}): Uint8Array {
  const parts = [
    `v=${meta.v}`,
    `room=${meta.roomId}`,
    `sender=${meta.senderId}`,
    `id=${meta.msgId}`,
    `seq=${meta.seq}`,
    `ts=${meta.timestamp}`,
  ];
  return utf8ToBytes(parts.join('\u0000'));
}

export function validateEncryptedEnvelope(
  raw: unknown,
  maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES,
): EncryptedEnvelope {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ValidationError('INVALID_ENVELOPE', 'Envelope must be a plain object');
  }

  const obj = raw as Record<string, unknown>;

  if (obj.v !== PROTOCOL_VERSION) {
    throw new ValidationError('INVALID_ENVELOPE', 'Unsupported envelope protocol version');
  }

  validateRoomId(obj.roomId);
  validateSenderId(obj.senderId);

  if (typeof obj.msgId !== 'string' || obj.msgId.length < 8 || obj.msgId.length > 128) {
    throw new ValidationError('INVALID_ENVELOPE', 'Invalid envelope msgId');
  }
  if (!/^[a-zA-Z0-9_-]+$/.test(obj.msgId)) {
    throw new ValidationError('INVALID_ENVELOPE', 'msgId contains disallowed characters');
  }

  if (typeof obj.seq !== 'number' || !Number.isSafeInteger(obj.seq) || obj.seq < 1) {
    throw new ValidationError('INVALID_ENVELOPE', 'Envelope seq must be a positive safe integer');
  }

  if (typeof obj.timestamp !== 'number' || !Number.isSafeInteger(obj.timestamp) || obj.timestamp <= 0) {
    throw new ValidationError('INVALID_ENVELOPE', 'Envelope timestamp must be a positive safe integer');
  }

  if (typeof obj.iv !== 'string' || obj.iv.length === 0 || obj.iv.length > 32) {
    throw new ValidationError('INVALID_ENVELOPE', 'Invalid envelope IV');
  }

  const ivBytes = base64ToBytes(obj.iv, 'iv');
  if (ivBytes.byteLength !== AES_GCM_IV_BYTES) {
    throw new ValidationError(
      'INVALID_ENVELOPE',
      `IV must decode to exactly ${AES_GCM_IV_BYTES} bytes`,
    );
  }

  if (typeof obj.ciphertext !== 'string' || obj.ciphertext.length === 0) {
    throw new ValidationError('INVALID_ENVELOPE', 'Envelope ciphertext must be a non-empty string');
  }

  const maxBase64Len = Math.ceil((maxPayloadBytes + 16) / 3) * 4 + 4;
  if (obj.ciphertext.length > maxBase64Len) {
    throw new ValidationError(
      'PAYLOAD_TOO_LARGE',
      'Encrypted payload exceeds maximum permitted size',
    );
  }

  const estimatedBytes = estimateBase64DecodedBytes(obj.ciphertext);
  if (estimatedBytes < 16) {
    // AES-GCM tag alone is 16 bytes
    throw new ValidationError('INVALID_ENVELOPE', 'Ciphertext too short to include GCM authentication tag');
  }
  if (estimatedBytes > maxPayloadBytes + 16) {
    throw new ValidationError('PAYLOAD_TOO_LARGE', 'Encrypted payload exceeds maximum permitted bytes');
  }

  // Validate strict base64 format without holding large extra references
  base64ToBytes(obj.ciphertext, 'ciphertext');

  return {
    v: PROTOCOL_VERSION,
    roomId: obj.roomId,
    senderId: obj.senderId,
    msgId: obj.msgId,
    seq: obj.seq,
    timestamp: obj.timestamp,
    iv: obj.iv,
    ciphertext: obj.ciphertext,
  };
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function parseServerWireMessage(rawText: string, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES): ServerWireMessage {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new ValidationError('INVALID_ENVELOPE', 'Malformed JSON wire message', true, { cause: err });
  }

  if (!isRecord(parsed) || typeof parsed.type !== 'string') {
    throw new ValidationError('INVALID_ENVELOPE', 'Wire message missing type field');
  }

  switch (parsed.type) {
    case 'auth:ok': {
      if (typeof parsed.userId !== 'string' || parsed.userId.length === 0) {
        throw new ValidationError('INVALID_ENVELOPE', 'auth:ok missing userId');
      }
      const rooms = Array.isArray(parsed.rooms)
        ? parsed.rooms.filter((r): r is string => typeof r === 'string')
        : undefined;
      return { type: 'auth:ok', userId: parsed.userId, rooms };
    }
    case 'room:joined': {
      validateRoomId(parsed.roomId);
      const peers = Array.isArray(parsed.peers)
        ? parsed.peers.filter((p): p is string => typeof p === 'string')
        : [];
      return { type: 'room:joined', roomId: parsed.roomId, peers };
    }
    case 'room:left': {
      validateRoomId(parsed.roomId);
      return { type: 'room:left', roomId: parsed.roomId };
    }
    case 'peer:joined': {
      validateRoomId(parsed.roomId);
      validateSenderId(parsed.peerId);
      return { type: 'peer:joined', roomId: parsed.roomId, peerId: parsed.peerId };
    }
    case 'peer:left': {
      validateRoomId(parsed.roomId);
      validateSenderId(parsed.peerId);
      return { type: 'peer:left', roomId: parsed.roomId, peerId: parsed.peerId };
    }
    case 'sync': {
      const envelope = validateEncryptedEnvelope(parsed.envelope, maxPayloadBytes);
      return { type: 'sync', envelope };
    }
    case 'ack': {
      validateRoomId(parsed.roomId);
      if (typeof parsed.msgId !== 'string') {
        throw new ValidationError('INVALID_ENVELOPE', 'ack missing msgId');
      }
      return { type: 'ack', roomId: parsed.roomId, msgId: parsed.msgId };
    }
    case 'pong': {
      if (typeof parsed.ts !== 'number') {
        throw new ValidationError('INVALID_ENVELOPE', 'pong missing timestamp');
      }
      return { type: 'pong', ts: parsed.ts };
    }
    case 'error': {
      return {
        type: 'error',
        code: typeof parsed.code === 'string' ? parsed.code : 'SERVER_ERROR',
        message: typeof parsed.message === 'string' ? parsed.message : 'Server reported an error',
        roomId: typeof parsed.roomId === 'string' ? parsed.roomId : undefined,
      };
    }
    default:
      throw new ValidationError('INVALID_ENVELOPE', `Unknown server wire message type: ${parsed.type}`);
  }
}

export function parseClientWireMessage(rawText: string, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES): ClientWireMessage {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new ValidationError('INVALID_ENVELOPE', 'Malformed JSON client message', true, { cause: err });
  }

  if (!isRecord(parsed) || typeof parsed.type !== 'string') {
    throw new ValidationError('INVALID_ENVELOPE', 'Client wire message missing type');
  }

  switch (parsed.type) {
    case 'auth': {
      if (typeof parsed.token !== 'string' || parsed.token.length === 0 || parsed.token.length > 8192) {
        throw new ValidationError('INVALID_ENVELOPE', 'Invalid auth token format');
      }
      return { type: 'auth', token: parsed.token };
    }
    case 'join': {
      validateRoomId(parsed.roomId);
      return { type: 'join', roomId: parsed.roomId };
    }
    case 'leave': {
      validateRoomId(parsed.roomId);
      return { type: 'leave', roomId: parsed.roomId };
    }
    case 'sync': {
      const envelope = validateEncryptedEnvelope(parsed.envelope, maxPayloadBytes);
      return { type: 'sync', envelope };
    }
    case 'ping': {
      if (typeof parsed.ts !== 'number' || !Number.isFinite(parsed.ts)) {
        throw new ValidationError('INVALID_ENVELOPE', 'Invalid ping timestamp');
      }
      return { type: 'ping', ts: parsed.ts };
    }
    default:
      throw new ValidationError('INVALID_ENVELOPE', `Unknown client message type: ${parsed.type}`);
  }
}
