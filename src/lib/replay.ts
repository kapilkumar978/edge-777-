import { ReplayError } from './errors.js';
import {
  DEFAULT_MAX_CLOCK_SKEW_MS,
  DEFAULT_MAX_MESSAGE_AGE_MS,
  type EncryptedEnvelope,
  type ReplayProtectionOptions,
} from './types.js';

interface SenderWindowState {
  highestSeq: number;
  /** Bitmask covering [highestSeq - windowSize + 1 .. highestSeq], bit 0 = highestSeq */
  bitmap: bigint;
}

/**
 * Protects a room against replay attacks, expired messages, and duplicate deliveries.
 * Tracks per-sender sliding sequence windows AND a bounded msgId deduplication map.
 */
export class ReplayGuard {
  private readonly maxMessageAgeMs: number;
  private readonly maxClockSkewMs: number;
  private readonly sequenceWindowSize: number;
  private readonly maxSeenIds: number;

  private readonly seenMsgIds = new Map<string, number>();
  private readonly senderWindows = new Map<string, SenderWindowState>();

  constructor(options: ReplayProtectionOptions = {}) {
    this.maxMessageAgeMs = options.maxMessageAgeMs ?? DEFAULT_MAX_MESSAGE_AGE_MS;
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    this.sequenceWindowSize = Math.min(Math.max(options.sequenceWindowSize ?? 64, 1), 256);
    this.maxSeenIds = Math.max(options.maxSeenIds ?? 10_000, 100);
  }

  /**
   * Validates timestamp freshness, duplicate msgId, and per-sender sequence replay window.
   * IMPORTANT: Call `commit(envelope)` AFTER AES-GCM decryption succeeds so an unauthenticated
   * attacker cannot poison the sequence window with bogus packets!
   */
  public verifyCandidate(envelope: EncryptedEnvelope, now = Date.now()): void {
    const age = now - envelope.timestamp;
    if (age > this.maxMessageAgeMs) {
      throw new ReplayError('MESSAGE_EXPIRED', 'Message timestamp is older than maximum allowed age');
    }
    if (-age > this.maxClockSkewMs) {
      throw new ReplayError('MESSAGE_EXPIRED', 'Message timestamp exceeds allowed future clock skew');
    }

    const dedupKey = `${envelope.senderId}\u0000${envelope.msgId}`;
    if (this.seenMsgIds.has(dedupKey)) {
      throw new ReplayError('DUPLICATE_MESSAGE', 'Duplicate message ID already processed');
    }

    const state = this.senderWindows.get(envelope.senderId);
    if (!state) {
      return;
    }

    if (envelope.seq > state.highestSeq) {
      return;
    }

    const delta = state.highestSeq - envelope.seq;
    if (delta >= this.sequenceWindowSize) {
      throw new ReplayError(
        'REPLAY_DETECTED',
        'Sequence number is older than the accepted replay window',
      );
    }

    const mask = 1n << BigInt(delta);
    if ((state.bitmap & mask) !== 0n) {
      throw new ReplayError(
        'REPLAY_DETECTED',
        'Sequence number has already been processed for this sender',
      );
    }
  }

  /**
   * Records a verified & authenticated envelope in the deduplication and sequence window state.
   */
  public commit(envelope: EncryptedEnvelope, now = Date.now()): void {
    this.pruneExpiredIds(now);

    const dedupKey = `${envelope.senderId}\u0000${envelope.msgId}`;
    this.seenMsgIds.set(dedupKey, now);

    // Enforce bounded capacity (evict oldest entries first since Map preserves insertion order)
    while (this.seenMsgIds.size > this.maxSeenIds) {
      const oldestKey = this.seenMsgIds.keys().next().value;
      if (oldestKey === undefined) break;
      this.seenMsgIds.delete(oldestKey);
    }

    const state = this.senderWindows.get(envelope.senderId);
    if (!state) {
      this.senderWindows.set(envelope.senderId, {
        highestSeq: envelope.seq,
        bitmap: 1n,
      });
      return;
    }

    if (envelope.seq > state.highestSeq) {
      const shift = envelope.seq - state.highestSeq;
      if (shift >= this.sequenceWindowSize) {
        state.bitmap = 1n;
      } else {
        const windowMask = (1n << BigInt(this.sequenceWindowSize)) - 1n;
        state.bitmap = ((state.bitmap << BigInt(shift)) | 1n) & windowMask;
      }
      state.highestSeq = envelope.seq;
    } else {
      const delta = state.highestSeq - envelope.seq;
      if (delta < this.sequenceWindowSize) {
        state.bitmap |= 1n << BigInt(delta);
      }
    }
  }

  public reset(): void {
    this.seenMsgIds.clear();
    this.senderWindows.clear();
  }

  private pruneExpiredIds(now: number): void {
    const expiryCutoff = now - this.maxMessageAgeMs - this.maxClockSkewMs;
    for (const [key, recordedAt] of this.seenMsgIds) {
      if (recordedAt < expiryCutoff) {
        this.seenMsgIds.delete(key);
      } else {
        // Map preserves insertion order, so entries are roughly chronological
        break;
      }
    }
  }
}
