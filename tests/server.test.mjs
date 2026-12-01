import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp, digest } from '../server/app.mjs';
import { MemoryStore } from '../server/store.mjs';
import { decodeReport } from '../server/wire.mjs';

const password = 'a-long-unique-test-passphrase';

function frame(payload = {}) {
  const header = Buffer.alloc(65);
  Buffer.from([78, 77, 84, 1, 1]).copy(header);
  [1700000000n, 100n, 16000000n, 8000000n].forEach((value, index) => header.writeBigUInt64BE(value, 9 + index * 8));
  [12, 24, 1024].forEach((value, index) => header.writeDoubleBE(value, 41 + index * 8));
  const metadata = Buffer.from(JSON.stringify({ hardware: 'Test CPU', apps: [{ id: 'test', name: 'App', running: false }], ...payload }));
  const output = Buffer.concat([header, metadata]);
  output.writeUInt32BE(output.length - 9, 5);
  return output;
}

async function fixture(t) {
  const store = new MemoryStore();
  const server = http.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  server.on('request', createApp({ store, origin }));
  t.after(() => server.close());

  async function request(path, data, cookie, extra = {}) {
    return fetch(origin + path, {
      method: data === undefined ? 'GET' : 'POST',
      headers: {
        ...(data === undefined ? {} : { 'Content-Type': 'application/json', 'X-MTR-Request': '1' }),
        ...(cookie ? { Cookie: cookie } : {}),
        ...extra,
      },
      ...(data === undefined ? {} : { body: Buffer.isBuffer(data) ? data : JSON.stringify(data) }),
    });
  }

  async function createAccount(username = 'owner') {
    const response = await request('/api/setup', { username, password });
    assert.equal(response.status, 200);
  }

  async function login(username = 'owner') {
    const response = await request('/api/login', { username, password });
    assert.equal(response.status, 200);
    return response.headers.get('set-cookie').split(';')[0];
  }

  return { store, request, createAccount, login };
}

test('binary telemetry rejects truncation, trailing bytes and wrong version', () => {
  const valid = frame({ cpuTemp: 61, gpuTemp: 67, cpuPower: null, gpuPower: 92.5, vramTotal: 8 * 1024 ** 3 });
  const decoded = decodeReport(valid).metrics;
  assert.equal(decoded.cpu, 12);
  assert.equal(decoded.cpuTemp, 61);
  assert.equal(decoded.gpuTemp, 67);
  assert.equal(decoded.cpuPower, null);
  assert.equal(decoded.gpuPower, 92.5);
  assert.equal(decoded.vramTotal, 8 * 1024 ** 3);
  const wrongVersion = Buffer.from(valid);
  wrongVersion[3] = 2;
  for (const invalid of [valid.subarray(0, 60), Buffer.concat([valid, Buffer.from([0])]), wrongVersion]) {
    assert.throws(() => decodeReport(invalid));
  }
});

test('registration creates isolated accounts and rejects duplicate usernames', async t => {
  const { request, createAccount, login } = await fixture(t);
  assert.equal((await request('/api/state')).status, 401);
  assert.equal((await request('/api/setup', { username: 'shortpass', password: '1234567' })).status, 400);
  await createAccount('Owner');
  assert.equal((await request('/api/setup', { username: 'owner', password })).status, 409);
  await createAccount('Partner');
  const first = await login('owner');
  const second = await login('partner');
  assert.equal((await request('/api/state', undefined, first)).status, 200);
  assert.equal((await request('/api/state', undefined, second)).status, 200);
});

test('login creates HttpOnly session, revokes older session and logout revokes current', async t => {
  const { request, createAccount, login } = await fixture(t);
  await createAccount();
  const response = await request('/api/login', { username: 'owner', password });
  assert.equal(response.status, 200);
  assert.match(response.headers.get('set-cookie'), /HttpOnly/);
  assert.match(response.headers.get('set-cookie'), /SameSite=Strict/);
  const first = response.headers.get('set-cookie').split(';')[0];
  const second = await login();
  assert.equal((await request('/api/state', undefined, first)).status, 401);
  assert.equal((await request('/api/state', undefined, second)).status, 200);
  assert.equal((await request('/api/logout', {}, second, { Origin: 'https://evil.example' })).status, 404);
  assert.equal((await request('/api/logout', {}, second)).status, 200);
  assert.equal((await request('/api/state', undefined, second)).status, 401);
});

test('five failed passwords trigger durable rate limit', async t => {
  const { request, createAccount } = await fixture(t);
  await createAccount();
  for (let index = 0; index < 5; index += 1) {
    assert.equal((await request('/api/login', { username: 'owner', password: 'incorrect' })).status, 401);
  }
  assert.equal((await request('/api/login', { username: 'owner', password })).status, 429);
});

test('short pairing code is single-use and agent access is isolated', async t => {
  const { store, request, createAccount, login } = await fixture(t);
  await createAccount();
  const cookie = await login();
  const pair = await (await request('/api/pair', {}, cookie)).json();
  assert.match(pair.code, /^[A-Z2-9]{10}$/);
  const claim = await request('/api/claim', { code: pair.code }, null, { 'X-MTR-Installer': '1' });
  assert.equal(claim.status, 200);
  const claimed = await claim.json();
  assert.equal((await request('/api/claim', { code: pair.code }, null, { 'X-MTR-Installer': '1' })).status, 404);
  const headers = { 'Content-Type': 'application/octet-stream', Authorization: `Bearer ${claimed.config.token}` };
  assert.equal((await request('/relay', frame(), null, headers)).status, 401);
  assert.equal((await request('/agent', frame(), null, headers)).status, 200);
  const id = store.state.usernames.owner;
  assert.notEqual(store.state.users[id].agentHash, claimed.config.token);
});

test('allowlist, queue, result acknowledgement and replay protection', async t => {
  const { store, request, createAccount, login } = await fixture(t);
  await createAccount();
  const cookie = await login();
  const pair = await (await request('/api/pair', {}, cookie)).json();
  const claimed = await (await request('/api/claim', { code: pair.code }, null, { 'X-MTR-Installer': '1' })).json();
  const headers = { 'Content-Type': 'application/octet-stream', Authorization: `Bearer ${claimed.config.token}` };
  await request('/agent', frame(), null, headers);
  assert.equal((await request('/api/command', { action: 'open', app: 'unknown' }, cookie)).status, 400);
  assert.equal((await request('/api/command', { action: 'shell' }, cookie)).status, 400);
  const queued = await (await request('/api/command', { action: 'open', app: 'test' }, cookie)).json();
  let response = await request('/agent', frame(), null, headers);
  let command = JSON.parse(Buffer.from(await response.arrayBuffer()).subarray(9));
  assert.equal(command.id, queued.id);
  response = await request('/agent', frame({ result: { id: queued.id, ok: true, detail: 'Opened' } }), null, headers);
  command = JSON.parse(Buffer.from(await response.arrayBuffer()).subarray(9));
  assert.deepEqual(command, {});
  const id = store.state.usernames.owner;
  assert.equal(store.state.users[id].results.length, 1);
  await request('/agent', frame({ result: { id: queued.id, ok: true, detail: 'Duplicate' } }), null, headers);
  assert.equal(store.state.users[id].results.length, 1);
});

test('expired commands never reach agent and offline PCs reject commands', async t => {
  const { store, request, createAccount, login } = await fixture(t);
  await createAccount();
  const cookie = await login();
  const id = store.state.usernames.owner;
  const token = 'a'.repeat(64);
  store.state.users[id].agentHash = digest(token);
  store.state.users[id].commands = [{ id: 'expired', action: 'shutdown', expires: 1 }];
  assert.equal((await request('/api/command', { action: 'shutdown' }, cookie)).status, 409);
  const response = await request('/agent', frame(), null, {
    'Content-Type': 'application/octet-stream',
    Authorization: `Bearer ${id}.${token}`,
  });
  assert.deepEqual(JSON.parse(Buffer.from(await response.arrayBuffer()).subarray(9)), {});
});

test('concurrent per-user mutations stay isolated', async () => {
  const store = new MemoryStore();
  store.state.users.alpha = { events: [] };
  store.state.users.bravo = { events: [] };
  await Promise.all(Array.from({ length: 40 }, (_, index) => {
    const id = index % 2 ? 'alpha' : 'bravo';
    return store.transactUser(id, user => user.events.push(index));
  }));
  assert.equal(store.state.users.alpha.events.length, 20);
  assert.equal(store.state.users.bravo.events.length, 20);
});
