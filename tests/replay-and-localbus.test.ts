import assert from 'node:assert/strict';
import test from 'node:test';
import {
  E2eeSyncClient,
  E2eeSyncRoom,
  encryptState,
  deriveRoomKey,
  LocalBus,
  ReplayError,
  TransportError,
  type EncryptedEnvelope,
  type StateMetadata,
} from '../src/lib/index.js';

const TEST_ITERATIONS = 100_000;

test('Alice-Bob bidirectional communication and multi-room isolation over LocalBus', async () => {
  const bus = new LocalBus();
  const aliceClient = new E2eeSyncClient({
    senderId: 'alice',
    transport: bus.createTransport('alice'),
    keyDerivation: { iterations: TEST_ITERATIONS },
  });
  const bobClient = new E2eeSyncClient({
    senderId: 'bob',
    transport: bus.createTransport('bob'),
    keyDerivation: { iterations: TEST_ITERATIONS },
  });

  await Promise.all([aliceClient.connect(), bobClient.connect()]);

  const aliceRoomA = await aliceClient.joinRoom<{ msg: string }>('room-a', {
    passphrase: 'room-a-secret-key',
  });
  const bobRoomA = await bobClient.joinRoom<{ msg: string }>('room-a', {
    passphrase: 'room-a-secret-key',
  });
  const bobRoomB = await bobClient.joinRoom<{ msg: string }>('room-b', {
    passphrase: 'room-b-secret-key',
  });

  const receivedA: Array<{ state: { msg: string }; meta: StateMetadata }> = [];
  const receivedB: Array<{ state: { msg: string }; meta: StateMetadata }> = [];

  bobRoomA.onState((state, meta) => receivedA.push({ state, meta }));
  bobRoomB.onState((state, meta) => receivedB.push({ state, meta }));

  await aliceRoomA.publish({ msg: 'hello bob in room A' });
  await bobRoomA.publish({ msg: 'ack from bob' });

  // Wait a microtask tick for async decryption
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(receivedA.length, 1);
  assert.equal(receivedA[0]?.state.msg, 'hello bob in room A');
  assert.equal(receivedA[0]?.meta.senderId, 'alice');
  assert.equal(receivedB.length, 0);

  // Leaving room-a stops further state delivery
  await bobClient.leave('room-a');
  await aliceRoomA.publish({ msg: 'after bob left' });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(receivedA.length, 1);

  await Promise.all([aliceClient.disconnect(), bobClient.disconnect()]);
  bus.close();
});

test('Duplicate message delivery is dropped and replay attacks are rejected', async () => {
  const bus = new LocalBus();
  const aliceTransport = bus.createTransport('alice');
  const bobTransport = bus.createTransport('bob');

  const aliceRoom = new E2eeSyncRoom<{ count: number }>({
    roomId: 'replay-room',
    senderId: 'alice',
    transport: aliceTransport,
    passphrase: 'replay-test-secret',
    keyDerivation: { iterations: TEST_ITERATIONS },
    replayProtection: {
      maxMessageAgeMs: 60_000,
      maxClockSkewMs: 5_000,
      sequenceWindowSize: 8,
    },
  });

  const bobRoom = new E2eeSyncRoom<{ count: number }>({
    roomId: 'replay-room',
    senderId: 'bob',
    transport: bobTransport,
    passphrase: 'replay-test-secret',
    keyDerivation: { iterations: TEST_ITERATIONS },
    replayProtection: {
      maxMessageAgeMs: 60_000,
      maxClockSkewMs: 5_000,
      sequenceWindowSize: 8,
    },
  });

  await Promise.all([aliceRoom.connect(), bobRoom.connect()]);

  const delivered: number[] = [];
  const errors: string[] = [];
  bobRoom.onState((s) => delivered.push(s.count));
  bobRoom.onError((err) => errors.push(err.code));

  const env1 = await aliceRoom.publish({ count: 1 });
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(delivered, [1]);

  // 1. Exact duplicate delivery (same msgId & seq)
  const dupAccepted = await bobRoom.receiveEnvelope(env1);
  assert.equal(dupAccepted, false);
  assert.deepEqual(delivered, [1]);
  assert.equal(bobRoom.getStats().duplicatesDropped, 1);

  // 2. Advance sequence window past windowSize=8, then replay an old sequence with a fresh msgId
  const key = await deriveRoomKey('replay-test-secret', 'replay-room', {
    iterations: TEST_ITERATIONS,
  });
  for (let i = 2; i <= 12; i++) {
    await aliceRoom.publish({ count: i });
  }
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(delivered.length, 12);

  // Construct an authenticated envelope with stale seq=2 (outside window of 8 from seq=12)
  const staleSeqEnvelope: EncryptedEnvelope = await encryptState({
    key,
    roomId: 'replay-room',
    senderId: 'alice',
    seq: 2,
    state: { count: 999 },
  });

  const staleAccepted = await bobRoom.receiveEnvelope(staleSeqEnvelope);
  assert.equal(staleAccepted, false);
  assert.equal(bobRoom.getStats().replaysRejected, 1);
  assert.ok(errors.includes('REPLAY_DETECTED'));

  // 3. Expired timestamp replay
  const expiredEnvelope: EncryptedEnvelope = await encryptState({
    key,
    roomId: 'replay-room',
    senderId: 'alice',
    seq: 99,
    timestamp: Date.now() - 120_000,
    state: { count: 1000 },
  });

  const expiredAccepted = await bobRoom.receiveEnvelope(expiredEnvelope);
  assert.equal(expiredAccepted, false);
  assert.ok(errors.includes('MESSAGE_EXPIRED'));

  // 4. Bogus unauthenticated envelope at high seq=500 must NOT poison sequence window for real seq=13
  const bogusEnvelope: EncryptedEnvelope = {
    ...env1,
    msgId: 'bogus-unauthenticated-id',
    seq: 500,
    timestamp: Date.now(),
  };
  await bobRoom.receiveEnvelope(bogusEnvelope);
  assert.ok(errors.includes('DECRYPTION_FAILED'));

  await aliceRoom.publish({ count: 13 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(delivered.at(-1), 13);

  await Promise.all([aliceRoom.leave(), bobRoom.leave()]);
  bus.close();
});

test('LocalBus rejects initialization in production unless explicitly overridden', () => {
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    assert.throws(
      () => new LocalBus(),
      (err: unknown) => err instanceof TransportError && err.code === 'PRODUCTION_DISABLED',
    );
    const allowed = new LocalBus({ allowInProduction: true });
    allowed.close();
  } finally {
    process.env.NODE_ENV = prevEnv;
  }
});

test('ReplayError class has expected error code', () => {
  const err = new ReplayError('REPLAY_DETECTED', 'replayed');
  assert.equal(err.code, 'REPLAY_DETECTED');
});
