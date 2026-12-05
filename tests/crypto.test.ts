import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CryptoError,
  decryptState,
  deriveRoomKey,
  encryptState,
  generateSalt,
  importRawAes256Key,
  ValidationError,
} from '../src/lib/index.js';

const TEST_ITERATIONS = 100_000;

test('PBKDF2-SHA256 derives non-extractable AES-256-GCM keys and rejects weak inputs', async () => {
  const key = await deriveRoomKey('strong-passphrase-123', 'room-alpha', {
    iterations: TEST_ITERATIONS,
  });
  assert.equal(key.type, 'secret');
  assert.equal(key.extractable, false);
  assert.equal((key.algorithm as AesKeyAlgorithm).name, 'AES-GCM');
  assert.equal((key.algorithm as AesKeyAlgorithm).length, 256);

  await assert.rejects(
    () => deriveRoomKey('short', 'room-alpha', { iterations: TEST_ITERATIONS }),
    (err: unknown) => err instanceof CryptoError && err.code === 'WEAK_PASSPHRASE',
  );

  await assert.rejects(
    () => deriveRoomKey('strong-passphrase-123', 'room-alpha', { iterations: 10_000 }),
    (err: unknown) => err instanceof CryptoError && err.code === 'WEAK_ITERATIONS',
  );
});

test('AES-256-GCM encrypts and decrypts complex JSON payloads with explicit salt', async () => {
  const salt = generateSalt(16);
  const key = await deriveRoomKey('shared-room-secret', 'room-1', {
    salt,
    iterations: TEST_ITERATIONS,
  });

  const payload = {
    docTitle: 'Q4 Roadmap — Confidential 🔐',
    cursor: { line: 42, col: 9 },
    items: [1, true, null, { nested: 'value' }],
  };

  const envelope = await encryptState({
    key,
    roomId: 'room-1',
    senderId: 'alice',
    seq: 1,
    state: payload,
  });

  assert.equal(envelope.v, 1);
  assert.equal(envelope.roomId, 'room-1');
  assert.equal(envelope.senderId, 'alice');
  assert.equal(envelope.seq, 1);
  assert.ok(!JSON.stringify(envelope).includes('shared-room-secret'));
  assert.ok(!JSON.stringify(envelope).includes('Q4 Roadmap'));

  const result = await decryptState<typeof payload>(envelope, key);
  assert.deepEqual(result.state, payload);
  assert.equal(result.meta.senderId, 'alice');
  assert.equal(result.meta.seq, 1);
});

test('Wrong key, wrong room salt, or raw key mismatch fails GCM authentication', async () => {
  const aliceKey = await deriveRoomKey('correct-passphrase', 'room-1', {
    iterations: TEST_ITERATIONS,
  });
  const wrongPassKey = await deriveRoomKey('wrong-passphrase', 'room-1', {
    iterations: TEST_ITERATIONS,
  });
  const wrongRoomKey = await deriveRoomKey('correct-passphrase', 'room-2', {
    iterations: TEST_ITERATIONS,
  });
  const randomRawKey = await importRawAes256Key(globalThis.crypto.getRandomValues(new Uint8Array(32)));

  const envelope = await encryptState({
    key: aliceKey,
    roomId: 'room-1',
    senderId: 'alice',
    seq: 1,
    state: { secret: 'classified' },
  });

  for (const badKey of [wrongPassKey, wrongRoomKey, randomRawKey]) {
    await assert.rejects(
      () => decryptState(envelope, badKey),
      (err: unknown) => err instanceof CryptoError && err.code === 'DECRYPTION_FAILED',
    );
  }
});

test('Tampering with ciphertext, IV, or AAD header fields is rejected', async () => {
  const key = await deriveRoomKey('tamper-test-passphrase', 'room-1', {
    iterations: TEST_ITERATIONS,
  });

  const envelope = await encryptState({
    key,
    roomId: 'room-1',
    senderId: 'alice',
    seq: 5,
    state: { amount: 100 },
  });

  // 1. Tamper AAD (seq)
  await assert.rejects(
    () => decryptState({ ...envelope, seq: 6 }, key),
    (err: unknown) => err instanceof CryptoError && err.code === 'DECRYPTION_FAILED',
  );

  // 2. Tamper AAD (senderId)
  await assert.rejects(
    () => decryptState({ ...envelope, senderId: 'mallory' }, key),
    (err: unknown) => err instanceof CryptoError && err.code === 'DECRYPTION_FAILED',
  );

  // 3. Tamper AAD (roomId)
  await assert.rejects(
    () => decryptState({ ...envelope, roomId: 'room-other' }, key),
    (err: unknown) => err instanceof CryptoError && err.code === 'DECRYPTION_FAILED',
  );

  // 4. Tamper ciphertext byte
  const ctBytes = Buffer.from(envelope.ciphertext, 'base64');
  ctBytes[0] = ctBytes[0]! ^ 0xff;
  await assert.rejects(
    () => decryptState({ ...envelope, ciphertext: ctBytes.toString('base64') }, key),
    (err: unknown) => err instanceof CryptoError && err.code === 'DECRYPTION_FAILED',
  );

  // 5. Malformed IV length
  await assert.rejects(
    () => decryptState({ ...envelope, iv: Buffer.from([1, 2, 3]).toString('base64') }, key),
    (err: unknown) => err instanceof ValidationError && err.code === 'INVALID_ENVELOPE',
  );
});

test('IV uniqueness across 500 encryptions of identical state', async () => {
  const key = await deriveRoomKey('iv-uniqueness-passphrase', 'room-iv', {
    iterations: TEST_ITERATIONS,
  });

  const ivSet = new Set<string>();
  const ciphertextSet = new Set<string>();
  const total = 500;

  for (let i = 1; i <= total; i++) {
    const env = await encryptState({
      key,
      roomId: 'room-iv',
      senderId: 'alice',
      seq: i,
      state: { constant: 'same-payload' },
    });
    ivSet.add(env.iv);
    ciphertextSet.add(env.ciphertext);
  }

  assert.equal(ivSet.size, total);
  assert.equal(ciphertextSet.size, total);
});
