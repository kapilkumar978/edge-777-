import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  KeyRound,
  Lock,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import {
  E2eeSyncClient,
  E2eeSyncError,
  E2eeSyncRoom,
  WebSocketTransport,
  type ConnectionStatus,
  type EncryptedEnvelope,
  type RoomStats,
  type SecurityEvent,
  type StateMetadata,
} from './lib/index.js';

interface SyncPayload {
  message: string;
  revision: number;
  updatedAt: string;
}

interface DecryptedLogEntry {
  id: string;
  peer: 'Bob';
  state: SyncPayload;
  meta: StateMetadata;
}

interface SecurityCheckRecord {
  id: string;
  check: string;
  outcome: 'blocked' | 'rejected' | 'error';
  code: string;
  detail: string;
  timestamp: number;
}

const DEFAULT_PASSPHRASE = 'correct-horse-battery-staple-2026';
const EMPTY_STATS: RoomStats = {
  publishedCount: 0,
  receivedCount: 0,
  duplicatesDropped: 0,
  replaysRejected: 0,
  decryptionFailures: 0,
  invalidEnvelopes: 0,
};

function getWsUrl(): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws`;
}

async function fetchSyncToken(userId: string, rooms: string[]): Promise<string> {
  const res = await fetch('/api/auth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ userId, rooms }),
  });
  if (!res.ok) {
    throw new Error(`Token request failed (${res.status})`);
  }
  const data = (await res.json()) as { token: string };
  return data.token;
}

function StatusLabel({ status }: { status: ConnectionStatus }) {
  const isConnected = status === 'connected';
  const isError = status === 'error' || status === 'disconnected';
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium ${
        isConnected ? 'text-emerald-700' : isError ? 'text-rose-700' : 'text-amber-700'
      }`}
    >
      {isConnected ? (
        <Wifi className="w-3.5 h-3.5 shrink-0" />
      ) : (
        <WifiOff className="w-3.5 h-3.5 shrink-0" />
      )}
      <span className="capitalize">{status}</span>
    </span>
  );
}

export default function App() {
  const [roomId, setRoomId] = useState<'room-alpha' | 'room-beta'>('room-alpha');
  const [alicePassphrase, setAlicePassphrase] = useState(DEFAULT_PASSPHRASE);
  const [bobPassphrase, setBobPassphrase] = useState(DEFAULT_PASSPHRASE);
  const [messageInput, setMessageInput] = useState('Quarterly board metrics updated');
  const [revision, setRevision] = useState(1);

  const [aliceStatus, setAliceStatus] = useState<ConnectionStatus>('idle');
  const [bobStatus, setBobStatus] = useState<ConnectionStatus>('idle');
  const [aliceStats, setAliceStats] = useState<RoomStats>(EMPTY_STATS);
  const [bobStats, setBobStats] = useState<RoomStats>(EMPTY_STATS);

  const [lastEnvelope, setLastEnvelope] = useState<EncryptedEnvelope | null>(null);
  const [bobMessages, setBobMessages] = useState<DecryptedLogEntry[]>([]);
  const [securityLogs, setSecurityLogs] = useState<SecurityCheckRecord[]>([]);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);

  const aliceClientRef = useRef<E2eeSyncClient | null>(null);
  const bobClientRef = useRef<E2eeSyncClient | null>(null);
  const aliceRoomRef = useRef<E2eeSyncRoom<SyncPayload> | null>(null);
  const bobRoomRef = useRef<E2eeSyncRoom<SyncPayload> | null>(null);
  const lastEnvelopeRef = useRef<EncryptedEnvelope | null>(null);

  const appendSecurityLog = useCallback((entry: Omit<SecurityCheckRecord, 'id' | 'timestamp'>) => {
    setSecurityLogs((prev) => [
      {
        ...entry,
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp: Date.now(),
      },
      ...prev.slice(0, 19),
    ]);
  }, []);

  const refreshStats = useCallback(() => {
    if (aliceRoomRef.current) setAliceStats(aliceRoomRef.current.getStats());
    if (bobRoomRef.current) setBobStats(bobRoomRef.current.getStats());
  }, []);

  const teardownClients = useCallback(async () => {
    await Promise.all([
      aliceClientRef.current?.disconnect().catch(() => undefined),
      bobClientRef.current?.disconnect().catch(() => undefined),
    ]);
    aliceClientRef.current = null;
    bobClientRef.current = null;
    aliceRoomRef.current = null;
    bobRoomRef.current = null;
  }, []);

  const connectPeers = useCallback(async () => {
    setConnecting(true);
    setSetupError(null);
    await teardownClients();

    try {
      const wsUrl = getWsUrl();
      const aliceTransport = new WebSocketTransport({
        url: wsUrl,
        authToken: () => fetchSyncToken('alice', ['room-alpha', 'room-beta']),
        reconnect: { enabled: true, initialDelayMs: 400, maxDelayMs: 5000, maxAttempts: 5 },
      });
      const bobTransport = new WebSocketTransport({
        url: wsUrl,
        authToken: () => fetchSyncToken('bob', ['room-alpha', 'room-beta']),
        reconnect: { enabled: true, initialDelayMs: 400, maxDelayMs: 5000, maxAttempts: 5 },
      });

      const aliceClient = new E2eeSyncClient({
        senderId: 'alice',
        transport: aliceTransport,
        keyDerivation: { iterations: 120_000 },
      });
      const bobClient = new E2eeSyncClient({
        senderId: 'bob',
        transport: bobTransport,
        keyDerivation: { iterations: 120_000 },
      });

      aliceClient.onStatus(setAliceStatus);
      bobClient.onStatus(setBobStatus);

      aliceClientRef.current = aliceClient;
      bobClientRef.current = bobClient;

      await Promise.all([aliceClient.connect(), bobClient.connect()]);

      const aliceRoom = await aliceClient.joinRoom<SyncPayload>(roomId, {
        passphrase: alicePassphrase,
      });
      const bobRoom = await bobClient.joinRoom<SyncPayload>(roomId, {
        passphrase: bobPassphrase,
      });

      aliceRoom.onState(() => {
        refreshStats();
      });

      bobRoom.onState((state, meta) => {
        setBobMessages((prev) => [
          { id: meta.msgId, peer: 'Bob', state, meta },
          ...prev.slice(0, 14),
        ]);
        refreshStats();
      });

      bobRoom.onSecurityEvent((evt: SecurityEvent) => {
        appendSecurityLog({
          check: evt.type.replaceAll('_', ' '),
          outcome: 'blocked',
          code: evt.type.toUpperCase(),
          detail: evt.reason,
        });
        refreshStats();
      });

      bobRoom.onError((err: E2eeSyncError) => {
        refreshStats();
        if (err.code !== 'DECRYPTION_FAILED' && err.code !== 'REPLAY_DETECTED') {
          appendSecurityLog({
            check: 'Room Error Handler',
            outcome: 'error',
            code: err.code,
            detail: err.message,
          });
        }
      });

      aliceRoomRef.current = aliceRoom;
      bobRoomRef.current = bobRoom;
      setAliceStatus(aliceClient.getStatus());
      setBobStatus(bobClient.getStatus());
      refreshStats();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to connect peers';
      setSetupError(msg);
    } finally {
      setConnecting(false);
    }
  }, [alicePassphrase, bobPassphrase, roomId, teardownClients, refreshStats, appendSecurityLog]);

  useEffect(() => {
    void connectPeers();
    return () => {
      void teardownClients();
    };
  }, [connectPeers, teardownClients]);

  const handlePublish = async () => {
    const room = aliceRoomRef.current;
    if (!room) return;
    setSetupError(null);
    try {
      const nextRev = revision;
      const envelope = await room.publish({
        message: messageInput.trim() || 'Empty state',
        revision: nextRev,
        updatedAt: new Date().toISOString(),
      });
      setRevision(nextRev + 1);
      lastEnvelopeRef.current = envelope;
      setLastEnvelope(envelope);
      refreshStats();
    } catch (err) {
      setSetupError(err instanceof Error ? err.message : 'Publish failed');
    }
  };

  const handleReplayTest = async () => {
    const bobRoom = bobRoomRef.current;
    const captured = lastEnvelopeRef.current;
    if (!bobRoom || !captured) {
      setSetupError('Publish at least one state message from Alice before testing replay.');
      return;
    }
    const accepted = await bobRoom.receiveEnvelope(captured);
    if (!accepted) {
      refreshStats();
    }
  };

  const handleTamperTest = async () => {
    const bobRoom = bobRoomRef.current;
    const captured = lastEnvelopeRef.current;
    if (!bobRoom || !captured) {
      setSetupError('Publish at least one state message from Alice before testing tampering.');
      return;
    }
    const tampered: EncryptedEnvelope = {
      ...captured,
      msgId: `${captured.msgId}-tampered`,
      seq: captured.seq + 99,
    };
    await bobRoom.receiveEnvelope(tampered);
    refreshStats();
  };

  const handleUnauthorizedRoomTest = async () => {
    const bobClient = bobClientRef.current;
    if (!bobClient) return;
    try {
      await bobClient.joinRoom('vault-admin-only', { passphrase: bobPassphrase });
    } catch (err) {
      const code = err instanceof E2eeSyncError ? err.code : 'UNAUTHORIZED_ROOM';
      const detail = err instanceof Error ? err.message : 'Server rejected unauthorized join';
      appendSecurityLog({
        check: 'Unauthorized Room Join',
        outcome: 'rejected',
        code,
        detail,
      });
    }
  };

  const keysMatch = useMemo(
    () => alicePassphrase === bobPassphrase,
    [alicePassphrase, bobPassphrase],
  );

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#workspace"
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            edge-e2ee-sync
          </a>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
            <a
              href="#workspace"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Workspace
            </a>
            <a
              href="#wire-inspector"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Wire Inspector
            </a>
            <a
              href="#security-checks"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Security Checks
            </a>
            <a
              href="#integration"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              API Usage
            </a>
          </nav>

          <button
            type="button"
            onClick={() => void connectPeers()}
            disabled={connecting}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${connecting ? 'animate-spin' : ''}`} />
            Reconnect Peers
          </button>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-10 space-y-10">
        <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-8 border-b border-slate-200">
          <div className="max-w-2xl space-y-2">
            <p className="text-xs font-medium text-slate-500">
              Web Crypto AES-256-GCM · PBKDF2-SHA256 · Authenticated WebSocket Relay
            </p>
            <h1 className="text-3xl font-bold tracking-tight text-slate-900 text-balance">
              Live End-to-End Encrypted Sync Workbench
            </h1>
            <p className="text-sm text-slate-600 leading-relaxed">
              Alice and Bob derive non-extractable AES-256-GCM keys in the browser and exchange
              authenticated ciphertext over the server WebSocket relay without exposing keys or
              plaintext.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
              {(['room-alpha', 'room-beta'] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRoomId(r)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    roomId === r
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>
        </section>

        {setupError && (
          <div
            role="alert"
            className="flex items-center gap-3 p-4 bg-rose-50 border border-rose-200 rounded-lg text-sm text-rose-800"
          >
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{setupError}</span>
          </div>
        )}

        <section id="workspace" className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-100">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Peer A · Alice (Publisher)</h2>
                <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                  Room {roomId} · Published {aliceStats.publishedCount}
                </p>
              </div>
              <StatusLabel status={aliceStatus} />
            </div>

            <div className="space-y-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-slate-400" />
                  Alice Room Passphrase (local key derivation only)
                </span>
                <input
                  type="text"
                  value={alicePassphrase}
                  onChange={(e) => setAlicePassphrase(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700">
                  State Message to Encrypt &amp; Publish
                </span>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={messageInput}
                    onChange={(e) => setMessageInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handlePublish();
                    }}
                    className="flex-1 px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                  />
                  <button
                    type="button"
                    onClick={() => void handlePublish()}
                    disabled={aliceStatus !== 'connected'}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    Publish
                  </button>
                </div>
              </label>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-100">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Peer B · Bob (Subscriber)</h2>
                <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                  Received {bobStats.receivedCount} · Duplicates {bobStats.duplicatesDropped} ·
                  Auth Failures {bobStats.decryptionFailures}
                </p>
              </div>
              <StatusLabel status={bobStatus} />
            </div>

            <div className="space-y-4">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-700 flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-slate-400" />
                    Bob Room Passphrase
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setBobPassphrase((prev) =>
                        prev === alicePassphrase ? 'wrong-adversary-passphrase' : alicePassphrase,
                      )
                    }
                    className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-2 cursor-pointer"
                  >
                    {keysMatch ? 'Test Wrong Key' : 'Restore Matching Key'}
                  </button>
                </div>
                <input
                  type="text"
                  value={bobPassphrase}
                  onChange={(e) => setBobPassphrase(e.target.value)}
                  className={`w-full px-3 py-2 text-sm font-mono border rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15 ${
                    keysMatch
                      ? 'bg-slate-50 border-slate-200'
                      : 'bg-rose-50 border-rose-300 text-rose-900'
                  }`}
                />
              </div>

              <div className="space-y-2">
                <span className="text-xs font-medium text-slate-700 block">
                  Decrypted State Updates
                </span>
                {bobMessages.length === 0 ? (
                  <p className="text-xs text-slate-500 py-4 border border-dashed border-slate-200 rounded-lg text-center">
                    Publish a state update from Alice to verify end-to-end decryption on Bob.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg max-h-48 overflow-y-auto">
                    {bobMessages.map((entry) => (
                      <div
                        key={entry.id}
                        className="px-3 py-2.5 flex items-center justify-between gap-4 text-xs"
                      >
                        <div className="min-w-0">
                          <p className="font-medium text-slate-900 truncate">
                            {entry.state.message}
                          </p>
                          <p className="text-slate-500 font-mono tabular-nums mt-0.5">
                            seq {entry.meta.seq} · rev {entry.state.revision} · sender{' '}
                            {entry.meta.senderId}
                          </p>
                        </div>
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        <section id="wire-inspector" className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">
                Wire Envelope Inspector (Server View)
              </h2>
              <span className="text-xs text-slate-500">Server relays opaque ciphertext only</span>
            </div>

            {lastEnvelope ? (
              <pre className="p-4 bg-slate-900 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed">
                {JSON.stringify(lastEnvelope, null, 2)}
              </pre>
            ) : (
              <div className="p-6 border border-dashed border-slate-200 rounded-lg text-xs text-slate-500 text-center">
                No encrypted envelope captured yet. Click Publish on Alice to inspect the raw
                AES-256-GCM wire envelope.
              </div>
            )}
          </div>

          <div id="security-checks" className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900">
                Interactive Security Verification
              </h2>
              <p className="text-xs text-slate-500">
                Trigger live replay, AAD tampering, and server room authorization checks.
              </p>
            </div>

            <div className="flex flex-wrap gap-2.5">
              <button
                type="button"
                onClick={() => void handleReplayTest()}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                Inject Replay / Duplicate
              </button>
              <button
                type="button"
                onClick={() => void handleTamperTest()}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                Tamper Envelope AAD
              </button>
              <button
                type="button"
                onClick={() => void handleUnauthorizedRoomTest()}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Join Restricted Room
              </button>
            </div>

            <div className="border border-slate-200 rounded-lg divide-y divide-slate-100 max-h-52 overflow-y-auto">
              {securityLogs.length === 0 ? (
                <p className="p-4 text-xs text-slate-500 text-center">
                  Security events from replay, tampering, or unauthorized room attempts appear here.
                </p>
              ) : (
                securityLogs.map((log) => (
                  <div key={log.id} className="px-3 py-2.5 text-xs flex items-start justify-between gap-4">
                    <div>
                      <p className="font-medium text-slate-900 capitalize">{log.check}</p>
                      <p className="text-slate-500 mt-0.5">{log.detail}</p>
                    </div>
                    <span className="font-mono text-rose-700 font-medium shrink-0">{log.code}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </section>

        <section id="integration" className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">Production Library Usage</h2>
            <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-500">
              <span>Client &amp; Node.js</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </span>
          </div>
          <pre className="p-4 bg-slate-900 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed">
{`import { E2eeSyncClient, WebSocketTransport } from 'edge-e2ee-sync';

const transport = new WebSocketTransport({
  url: 'wss://sync.example.com/ws',
  authToken: () => fetchSessionToken(),
});

const client = new E2eeSyncClient({ senderId: 'alice', transport });
await client.connect();

const room = await client.joinRoom('doc-42', { passphrase: userRoomSecret });
const stop = room.onState((state, meta) => console.log(meta.senderId, state));
await room.publish({ cursor: { x: 120, y: 80 } });

// Clean up keys and leave room
await room.leave();`}
          </pre>
        </section>
      </main>
    </div>
  );
}
