import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { TransportError } from '../errors.js';
import { validateRoomId, validateSenderId } from '../protocol.js';

export interface SyncTokenPayload {
  sub: string;
  rooms: string[];
  iat: number;
  exp: number;
  jti: string;
}

export interface TokenAuthorityOptions {
  /** HMAC-SHA256 signing secret (at least 32 bytes). Defaults to process.env.SYNC_AUTH_SECRET or ephemeral CSPRNG secret. */
  secret?: string | Buffer;
  /** Default token lifetime in seconds (default 900 = 15 minutes). */
  defaultTtlSeconds?: number;
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64url');
}

function base64UrlDecodeToString(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

export function isRoomAllowed(allowedPatterns: readonly string[], roomId: string): boolean {
  for (const pattern of allowedPatterns) {
    if (pattern === '*') return true;
    if (pattern === roomId) return true;
    if (pattern.endsWith(':*')) {
      const prefix = pattern.slice(0, -1); // keeps trailing ':'
      if (roomId.startsWith(prefix)) return true;
    }
  }
  return false;
}

/**
 * Issues and verifies HMAC-SHA256 signed session tokens for WebSocket authentication
 * and room-level authorization.
 */
export class SyncTokenAuthority {
  private readonly signingKey: Buffer;
  private readonly defaultTtlSeconds: number;

  constructor(options: TokenAuthorityOptions = {}) {
    const rawSecret =
      options.secret ??
      (typeof process !== 'undefined' && process.env?.SYNC_AUTH_SECRET
        ? process.env.SYNC_AUTH_SECRET
        : undefined);

    if (rawSecret) {
      const buf = typeof rawSecret === 'string' ? Buffer.from(rawSecret, 'utf8') : rawSecret;
      if (buf.byteLength < 32) {
        throw new TransportError(
          'AUTH_FAILED',
          'Token signing secret must be at least 32 bytes',
          false,
        );
      }
      this.signingKey = Buffer.from(buf);
    } else {
      // Ephemeral per-process CSPRNG secret when no env secret is configured
      this.signingKey = randomBytes(32);
    }

    this.defaultTtlSeconds = options.defaultTtlSeconds ?? 900;
  }

  public issueToken(
    userId: string,
    rooms: readonly string[],
    ttlSeconds = this.defaultTtlSeconds,
  ): string {
    validateSenderId(userId);
    if (!Array.isArray(rooms) || rooms.length === 0 || rooms.length > 100) {
      throw new TransportError('AUTH_FAILED', 'Token must authorize 1 to 100 room patterns', false);
    }

    for (const r of rooms) {
      if (r !== '*' && !(r.endsWith(':*') && r.length >= 3)) {
        validateRoomId(r);
      }
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const payload: SyncTokenPayload = {
      sub: userId,
      rooms: [...rooms],
      iat: nowSec,
      exp: nowSec + Math.max(1, Math.floor(ttlSeconds)),
      jti: randomBytes(12).toString('hex'),
    };

    const headerPart = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'E2EE-SYNC' }));
    const payloadPart = base64UrlEncode(JSON.stringify(payload));
    const signingInput = `${headerPart}.${payloadPart}`;
    const signature = createHmac('sha256', this.signingKey).update(signingInput).digest();
    const signaturePart = base64UrlEncode(signature);

    return `${signingInput}.${signaturePart}`;
  }

  public verifyToken(token: string, nowMs = Date.now()): SyncTokenPayload {
    if (typeof token !== 'string' || token.length === 0 || token.length > 8192) {
      throw new TransportError('AUTH_FAILED', 'Malformed authentication token', false);
    }

    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new TransportError('AUTH_FAILED', 'Invalid token structure', false);
    }

    const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
    if (!headerPart || !payloadPart || !signaturePart) {
      throw new TransportError('AUTH_FAILED', 'Incomplete token segments', false);
    }

    const signingInput = `${headerPart}.${payloadPart}`;
    const expectedSig = createHmac('sha256', this.signingKey).update(signingInput).digest();
    let providedSig: Buffer;
    try {
      providedSig = Buffer.from(signaturePart, 'base64url');
    } catch {
      throw new TransportError('AUTH_FAILED', 'Invalid token signature encoding', false);
    }

    if (
      providedSig.byteLength !== expectedSig.byteLength ||
      !timingSafeEqual(providedSig, expectedSig)
    ) {
      throw new TransportError('AUTH_FAILED', 'Invalid token signature', false);
    }

    let header: unknown;
    let payload: unknown;
    try {
      header = JSON.parse(base64UrlDecodeToString(headerPart));
      payload = JSON.parse(base64UrlDecodeToString(payloadPart));
    } catch {
      throw new TransportError('AUTH_FAILED', 'Malformed token JSON', false);
    }

    if (
      typeof header !== 'object' ||
      header === null ||
      (header as { alg?: unknown }).alg !== 'HS256'
    ) {
      throw new TransportError('AUTH_FAILED', 'Unsupported token algorithm', false);
    }

    if (typeof payload !== 'object' || payload === null) {
      throw new TransportError('AUTH_FAILED', 'Invalid token payload', false);
    }

    const p = payload as Record<string, unknown>;
    validateSenderId(p.sub);

    if (
      !Array.isArray(p.rooms) ||
      !p.rooms.every((r) => typeof r === 'string' && r.length > 0 && r.length <= 128)
    ) {
      throw new TransportError('AUTH_FAILED', 'Invalid token room claims', false);
    }

    if (typeof p.exp !== 'number' || typeof p.iat !== 'number' || typeof p.jti !== 'string') {
      throw new TransportError('AUTH_FAILED', 'Invalid token temporal claims', false);
    }

    const nowSec = Math.floor(nowMs / 1000);
    if (p.exp <= nowSec) {
      throw new TransportError('AUTH_FAILED', 'Authentication token expired', false);
    }

    return {
      sub: p.sub,
      rooms: p.rooms,
      iat: p.iat,
      exp: p.exp,
      jti: p.jti,
    };
  }
}
