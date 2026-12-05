import { TransportError } from './errors.js';
import { validateEncryptedEnvelope, validateRoomId } from './protocol.js';
import type {
  ConnectionStatus,
  EncryptedEnvelope,
  SyncTransport,
  TransportCallbacks,
} from './types.js';

export interface LocalBusOptions {
  /**
   * LocalBus is strictly for local development and automated testing.
   * In production (`NODE_ENV === 'production'`), it refuses to initialize unless
   * explicitly overridden for test harnesses.
   */
  allowInProduction?: boolean;
  /** Optional BroadcastChannel name for syncing across same-origin browser tabs in development. */
  broadcastChannelName?: string;
}

interface BusPeer {
  id: string;
  rooms: Set<string>;
  deliver: (envelope: EncryptedEnvelope) => void;
  notifyPeerJoined: (roomId: string, peerId: string) => void;
  notifyPeerLeft: (roomId: string, peerId: string) => void;
}

function isProductionRuntime(): boolean {
  return (
    typeof process !== 'undefined' &&
    typeof process.env === 'object' &&
    process.env !== null &&
    process.env.NODE_ENV === 'production'
  );
}

/**
 * In-memory (and optional same-origin BroadcastChannel) development transport hub.
 * Do NOT use in production across remote clients; use WebSocketTransport + E2eeSyncServer instead.
 */
export class LocalBus {
  private readonly peers = new Map<string, BusPeer>();
  private readonly channel: BroadcastChannel | null = null;
  private peerCounter = 0;

  constructor(options: LocalBusOptions = {}) {
    if (isProductionRuntime() && !options.allowInProduction) {
      throw new TransportError(
        'PRODUCTION_DISABLED',
        'LocalBus is for development only. Use WebSocketTransport in production.',
        false,
      );
    }

    if (options.broadcastChannelName && typeof BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel(options.broadcastChannelName);
      this.channel.onmessage = (event: MessageEvent) => {
        try {
          const data = event.data as { originBusId?: string; envelope?: unknown } | undefined;
          if (!data || data.originBusId === this.busInstanceId) return;
          const envelope = validateEncryptedEnvelope(data.envelope);
          this.dispatchToLocalPeers(envelope, undefined);
        } catch {
          // Ignore malformed cross-tab messages
        }
      };
    }
  }

  private readonly busInstanceId = Math.random().toString(36).slice(2);

  public createTransport(peerLabel?: string): LocalBusTransport {
    const id = peerLabel ? `${peerLabel}-${++this.peerCounter}` : `local-peer-${++this.peerCounter}`;
    return new LocalBusTransport(this, id);
  }

  /** @internal */
  public registerPeer(peer: BusPeer): void {
    this.peers.set(peer.id, peer);
  }

  /** @internal */
  public unregisterPeer(peerId: string): void {
    const peer = this.peers.get(peerId);
    if (!peer) return;
    for (const roomId of peer.rooms) {
      this.notifyRoomPeers(roomId, peerId, 'left');
    }
    this.peers.delete(peerId);
  }

  /** @internal */
  public joinRoom(peerId: string, roomId: string): string[] {
    validateRoomId(roomId);
    const peer = this.peers.get(peerId);
    if (!peer) {
      throw new TransportError('DISCONNECTED', 'Peer is not connected to LocalBus');
    }
    const existingPeers: string[] = [];
    for (const [otherId, other] of this.peers) {
      if (otherId !== peerId && other.rooms.has(roomId)) {
        existingPeers.push(otherId);
      }
    }
    peer.rooms.add(roomId);
    this.notifyRoomPeers(roomId, peerId, 'joined');
    return existingPeers;
  }

  /** @internal */
  public leaveRoom(peerId: string, roomId: string): void {
    const peer = this.peers.get(peerId);
    if (!peer) return;
    if (peer.rooms.delete(roomId)) {
      this.notifyRoomPeers(roomId, peerId, 'left');
    }
  }

  /** @internal */
  public publish(envelope: EncryptedEnvelope, sourcePeerId?: string): void {
    this.dispatchToLocalPeers(envelope, sourcePeerId);
    if (this.channel) {
      this.channel.postMessage({
        originBusId: this.busInstanceId,
        envelope,
      });
    }
  }

  /**
   * Injects a raw envelope onto the bus (useful in tests for simulating replay/tampering attacks).
   */
  public injectRawEnvelope(envelope: EncryptedEnvelope): void {
    this.dispatchToLocalPeers(envelope, undefined);
  }

  public close(): void {
    this.peers.clear();
    if (this.channel) {
      this.channel.close();
    }
  }

  private dispatchToLocalPeers(envelope: EncryptedEnvelope, sourcePeerId: string | undefined): void {
    for (const [peerId, peer] of this.peers) {
      if (sourcePeerId !== undefined && peerId === sourcePeerId) {
        continue;
      }
      if (peer.rooms.has(envelope.roomId)) {
        peer.deliver(envelope);
      }
    }
  }

  private notifyRoomPeers(roomId: string, actorId: string, event: 'joined' | 'left'): void {
    for (const [peerId, peer] of this.peers) {
      if (peerId !== actorId && peer.rooms.has(roomId)) {
        if (event === 'joined') {
          peer.notifyPeerJoined(roomId, actorId);
        } else {
          peer.notifyPeerLeft(roomId, actorId);
        }
      }
    }
  }
}

export class LocalBusTransport implements SyncTransport {
  public readonly name = 'local-bus-dev';
  private readonly bus: LocalBus;
  private readonly peerId: string;
  private readonly rooms = new Set<string>();
  private readonly listeners = new Set<TransportCallbacks>();
  private status: ConnectionStatus = 'idle';

  constructor(bus: LocalBus, peerId: string) {
    this.bus = bus;
    this.peerId = peerId;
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
    this.setStatus('connecting');
    this.bus.registerPeer({
      id: this.peerId,
      rooms: this.rooms,
      deliver: (envelope) => {
        for (const cb of this.listeners) {
          cb.onEnvelope(envelope);
        }
      },
      notifyPeerJoined: (roomId, peerId) => {
        for (const cb of this.listeners) {
          cb.onPeerJoined?.(roomId, peerId);
        }
      },
      notifyPeerLeft: (roomId, peerId) => {
        for (const cb of this.listeners) {
          cb.onPeerLeft?.(roomId, peerId);
        }
      },
    });
    this.setStatus('connected');
  }

  public async disconnect(): Promise<void> {
    if (this.status === 'disconnected') return;
    this.bus.unregisterPeer(this.peerId);
    this.rooms.clear();
    this.setStatus('disconnected');
  }

  public async joinRoom(roomId: string): Promise<void> {
    if (this.status !== 'connected') {
      throw new TransportError('DISCONNECTED', 'LocalBusTransport must be connected before joining a room');
    }
    const peers = this.bus.joinRoom(this.peerId, roomId);
    for (const cb of this.listeners) {
      cb.onRoomJoined?.(roomId, peers);
    }
  }

  public async leaveRoom(roomId: string): Promise<void> {
    this.bus.leaveRoom(this.peerId, roomId);
  }

  public async sendEnvelope(envelope: EncryptedEnvelope): Promise<void> {
    if (this.status !== 'connected') {
      throw new TransportError('DISCONNECTED', 'Cannot send envelope while disconnected');
    }
    if (!this.rooms.has(envelope.roomId)) {
      throw new TransportError('UNAUTHORIZED_ROOM', 'Peer has not joined target room');
    }
    this.bus.publish(envelope, this.peerId);
  }

  private setStatus(status: ConnectionStatus): void {
    this.status = status;
    for (const cb of this.listeners) {
      cb.onStatus(status);
    }
  }
}
