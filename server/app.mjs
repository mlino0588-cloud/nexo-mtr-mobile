import { randomBytes, createHash, timingSafeEqual, scrypt as scryptCallback } from 'node:crypto';
import { promisify } from 'node:util';
import { decodeReport, encodeCommand, MAX } from './wire.mjs';

const scrypt = promisify(scryptCallback);
const now = () => Math.floor(Date.now() / 1000);
const secret = () => randomBytes(32).toString('hex');
const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const pairingCode = () => Array.from(randomBytes(10), byte => alphabet[byte % alphabet.length]).join('');
const normalizeUsername = value => String(value || '').trim().toLocaleLowerCase('pt-BR');
const normalizeCode = value => String(value || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

export const digest = value => createHash('sha256').update(String(value)).digest('hex');
const equal = (left, right) => typeof left === 'string'
  && typeof right === 'string'
  && left.length === right.length
  && timingSafeEqual(Buffer.from(left), Buffer.from(right));

export async function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  return {
    salt,
    hash: (await scrypt(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })).toString('hex'),
  };
}

async function verify(password, account) {
  if (!account || typeof password !== 'string' || password.length > 256) return false;
  return equal((await hashPassword(password, account.salt)).hash, account.hash);
}

function fail(status, message) {
  return { status, json: { error: message } };
}

const ok = json => ({ status: 200, json });
const emptyUser = account => ({
  account,
  session: null,
  agentHash: null,
  relayHash: null,
  seen: 0,
  relaySeen: 0,
  metrics: { apps: [] },
  events: [],
  results: [],
  commands: [],
  inflight: {},
  lastPair: 0,
  pairCodeHash: null,
  pairExpires: 0,
});

function browserSession(request, state) {
  const raw = (request.headers.cookie || '').split(';')
    .map(value => value.trim())
    .find(value => value.startsWith('mtr_session='))
    ?.slice(12);
  if (!raw) return null;
  const split = raw.indexOf('.');
  if (split < 1) return null;
  const id = raw.slice(0, split);
  const token = raw.slice(split + 1);
  const user = state.users[id];
  return user?.session?.expires > now() && equal(digest(token), user.session.hash)
    ? { id, user }
    : null;
}

function tokenUser(request, state, role) {
  const raw = String(request.headers.authorization || '').replace(/^Bearer /, '');
  const split = raw.indexOf('.');
  if (split < 1) return null;
  const id = raw.slice(0, split);
  const token = raw.slice(split + 1);
  const user = state.users[id];
  const hash = role === 'relay' ? user?.relayHash : user?.agentHash;
  return user && hash && equal(digest(token), hash) ? { id, user } : null;
}

function cookie(value, age, secure) {
  return `mtr_session=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${secure ? '; Secure' : ''}`;
}

function validBrowser(request, origin) {
  return request.headers['x-mtr-request'] === '1'
    && (!request.headers.origin || request.headers.origin === origin)
    && String(request.headers['content-type'] || '').startsWith('application/json');
}

function validInstaller(request) {
  return request.headers['x-mtr-installer'] === '1'
    && String(request.headers['content-type'] || '').startsWith('application/json');
}

function trimUser(user) {
  user.events = (user.events || []).slice(-300);
  user.results = (user.results || []).slice(-50);
  user.commands ||= [];
  user.inflight ||= {};
  user.metrics ||= { apps: [] };
  return user;
}

export function createApp({ store, origin = 'http://localhost:8787' }) {
  return async function app(request, response) {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    const path = new URL(request.url, origin).pathname;
    const secure = origin.startsWith('https:');

    try {
      let body = Buffer.alloc(0);
      for await (const part of request) {
        body = Buffer.concat([body, Buffer.from(part)]);
        if (body.length > (path === '/screen' ? 1024 * 1024 : MAX + 8192)) {
          response.writeHead(413);
          response.end();
          return;
        }
      }

      let output;

      if (path === '/screen' && request.method === 'POST') {
        const snapshot = await store.read();
        const auth = tokenUser(request, snapshot, 'agent');
        if (!auth) output = fail(401, 'Não autorizado');
        else if (body.length < 4 || body[0] !== 255 || body[1] !== 216) output = fail(400, 'JPEG inválido');
        else {
          output = await store.transact(state => {
            const current = tokenUser(request, state, 'agent');
            if (!current) return fail(401, 'Token revogado');
            current.user.screen = { at: now(), data: body.toString('base64') };
            return ok({ saved: true });
          });
        }
      } else if (path === '/api/screenshot' && request.method === 'GET') {
        const state = await store.read();
        const auth = browserSession(request, state);
        const screen = auth?.user.screen;
        output = !auth
          ? fail(401, 'Não autorizado')
          : !screen || now() - screen.at > 60
            ? fail(404, 'Captura indisponível ou expirada')
            : { status: 200, binary: Buffer.from(screen.data, 'base64'), jpeg: true };
      } else if ((path === '/agent' || path === '/relay') && request.method === 'POST') {
        const role = path === '/agent' ? 'agent' : 'relay';
        const snapshot = await store.read();
        const auth = tokenUser(request, snapshot, role);
        if (!auth) output = fail(401, 'Acesso não autorizado');
        else {
          let report;
          try {
            report = decodeReport(body);
          } catch {
            output = fail(400, 'Frame inválido');
          }
          if (report) {
            output = await store.transact(state => {
              const current = tokenUser(request, state, role);
              if (!current) return fail(401, 'Token revogado');
              const user = trimUser(current.user);
              const timestamp = now();
              if (user.screen && timestamp - user.screen.at > 60) delete user.screen;
              if (role === 'agent') {
                if (user.seen && timestamp - user.seen > 90) {
                  user.events.push({
                    id: secret(),
                    at: timestamp,
                    kind: 'connection_gap',
                    detail: `Último contato ${user.seen}; duração e causa exatas desconhecidas`,
                  });
                }
                user.seen = timestamp;
                user.metrics = report.metrics;
                const known = new Set(user.events.map(event => event.id));
                for (const event of report.events || []) {
                  if (!known.has(event.id)) {
                    user.events.push(event);
                    known.add(event.id);
                  }
                }
              } else {
                user.relaySeen = timestamp;
              }
              const result = report.result;
              if (result && user.inflight[result.id]?.role === role) {
                user.results.push({ ...result, at: timestamp });
                delete user.inflight[result.id];
              }
              user.commands = user.commands.filter(command => command.expires > timestamp);
              for (const [id, command] of Object.entries(user.inflight)) {
                if (command.expires + 90 < timestamp) {
                  user.results.push({
                    id,
                    ok: false,
                    at: timestamp,
                    detail: 'Sem confirmação; o comando pode ter sido executado. Não repetir automaticamente.',
                  });
                  delete user.inflight[id];
                }
              }
              const index = user.commands.findIndex(command => (command.action === 'wake' ? 'relay' : 'agent') === role);
              let command = {};
              if (index >= 0) {
                command = user.commands.splice(index, 1)[0];
                user.inflight[command.id] = { role, expires: command.expires };
              }
              trimUser(user);
              return { status: 200, binary: encodeCommand(command) };
            });
          }
        }
      } else if (path === '/api/status' && request.method === 'GET') {
        const state = await store.read();
        output = ok({ ready: true, registrationOpen: Object.keys(state.users).length < 500 });
      } else if (path === '/api/state' && request.method === 'GET') {
        const state = await store.read();
        const auth = browserSession(request, state);
        const user = auth?.user;
        output = !auth
          ? fail(401, 'Entre para acessar seu PC')
          : ok({
            metrics: user.metrics,
            seen: user.seen,
            relaySeen: user.relaySeen,
            events: user.events,
            results: user.results,
            username: user.account.username,
            deviceId: user.account.deviceId,
          });
      } else if (path === '/api/claim' && request.method === 'POST' && validInstaller(request)) {
        let data;
        try {
          data = JSON.parse(body);
        } catch {
          output = fail(400, 'JSON inválido');
        }
        if (data) {
          output = await store.transact(state => {
            const timestamp = now();
            state.claimAttempts = state.claimAttempts.filter(value => value > timestamp - 900);
            if (state.claimAttempts.length >= 30) return fail(429, 'Muitas tentativas. Aguarde 15 minutos.');
            state.claimAttempts.push(timestamp);
            const codeHash = digest(normalizeCode(data.code));
            let match = null;
            for (const [id, user] of Object.entries(state.users)) {
              if (user.pairExpires > timestamp && user.pairCodeHash && equal(codeHash, user.pairCodeHash)) {
                match = { id, user };
                break;
              }
            }
            if (!match) return fail(404, 'Código inválido ou expirado');
            const agent = secret();
            const relay = secret();
            match.user.agentHash = digest(agent);
            match.user.relayHash = digest(relay);
            match.user.pairCodeHash = null;
            match.user.pairExpires = 0;
            match.user.seen = 0;
            match.user.relaySeen = 0;
            match.user.commands = [];
            match.user.inflight = {};
            return ok({
              config: {
                server: origin,
                token: match.id + '.' + agent,
                allowShutdown: false,
                allowScreenshot: false,
                apps: [],
              },
              deviceId: match.user.account.deviceId,
            });
          });
        }
      } else if (request.method === 'POST' && path.startsWith('/api/') && validBrowser(request, origin)) {
        let data;
        try {
          data = JSON.parse(body);
        } catch {
          output = fail(400, 'JSON inválido');
        }
        if (data) {
          if (path === '/api/setup') {
            const username = String(data.username || '').trim();
            const key = normalizeUsername(username);
            const password = data.password;
            if (username.length < 3 || username.length > 64 || typeof password !== 'string' || password.length < 14 || password.length > 256) {
              output = fail(400, 'Use um usuário de 3–64 caracteres e senha de pelo menos 14 caracteres');
            } else {
              const passwordData = await hashPassword(password);
              output = await store.transact(state => {
                const timestamp = now();
                state.registrations = state.registrations.filter(value => value > timestamp - 3600);
                if (state.registrations.length >= 20) return fail(429, 'Muitos cadastros. Tente novamente mais tarde.');
                if (Object.keys(state.users).length >= 500) return fail(503, 'Limite de contas atingido.');
                if (state.usernames[key]) return fail(409, 'Este usuário já existe.');
                const id = randomBytes(12).toString('hex');
                state.users[id] = emptyUser({
                  username,
                  ...passwordData,
                  deviceId: secret().slice(0, 12),
                });
                state.usernames[key] = id;
                state.registrations.push(timestamp);
                return ok({ created: true });
              });
            }
          } else if (path === '/api/login') {
            const key = normalizeUsername(data.username);
            const reserved = await store.transact(state => {
              const timestamp = now();
              const attempts = (state.loginAttempts[key] || []).filter(value => value > timestamp - 900);
              if (attempts.length >= 5) {
                state.loginAttempts[key] = attempts;
                return false;
              }
              attempts.push(timestamp);
              state.loginAttempts[key] = attempts;
              return true;
            });
            if (!reserved) output = fail(429, 'Muitas tentativas. Aguarde 15 minutos');
            else {
              const state = await store.read();
              const id = state.usernames[key];
              const user = state.users[id];
              const valid = user && await verify(data.password, user.account);
              if (!valid) output = fail(401, 'Usuário ou senha incorretos');
              else {
                const token = secret();
                output = await store.transact(current => {
                  const account = current.users[id];
                  if (!account) return fail(401, 'Conta indisponível');
                  account.session = { hash: digest(token), expires: now() + 7 * 86400 };
                  current.loginAttempts[key] = [];
                  return {
                    ...ok({ loggedIn: true }),
                    cookie: cookie(id + '.' + token, 7 * 86400, secure),
                  };
                });
              }
            }
          } else {
            output = await store.transact(async state => {
              const auth = browserSession(request, state);
              if (!auth) return fail(401, 'Sessão expirada');
              const user = trimUser(auth.user);
              if (path === '/api/logout') {
                user.session = null;
                return { ...ok({ loggedOut: true }), cookie: cookie('', 0, secure) };
              }
              if (path === '/api/pair') {
                if (!await verify(data.password, user.account)) return fail(403, 'Confirme sua senha');
                if (now() - user.lastPair < 30) return fail(429, 'Aguarde alguns segundos para gerar outro código');
                const code = pairingCode();
                user.pairCodeHash = digest(code);
                user.pairExpires = now() + 600;
                user.lastPair = now();
                return ok({ code, expiresIn: 600 });
              }
              if (path === '/api/command') {
                if (!['wake', 'shutdown', 'cancel_shutdown', 'refresh', 'screenshot', 'open', 'close'].includes(data.action)) {
                  return fail(400, 'Ação desconhecida');
                }
                if (['open', 'close'].includes(data.action)
                  && !(user.metrics.apps || []).some(app => app.id === data.app)) {
                  return fail(400, 'App não configurado no PC');
                }
                if (now() - (data.action === 'wake' ? user.relaySeen : user.seen) > 90) {
                  return fail(409, data.action === 'wake'
                    ? 'Relay offline. Configure WoL na rede do PC.'
                    : 'PC sem contato recente');
                }
                user.commands = user.commands.filter(command => command.expires > now());
                if (user.commands.length >= 4) return fail(429, 'Aguarde os comandos pendentes');
                const command = {
                  id: secret().slice(0, 32),
                  action: data.action,
                  app: data.app || '',
                  expires: now() + 60,
                };
                user.commands.push(command);
                return { status: 202, json: command };
              }
              return fail(404, 'Não encontrado');
            });
          }
        }
      } else {
        output = fail(404, 'Não encontrado');
      }

      if (output.cookie) response.setHeader('Set-Cookie', output.cookie);
      response.setHeader('Content-Type', output.jpeg
        ? 'image/jpeg'
        : output.binary
          ? 'application/octet-stream'
          : 'application/json');
      response.writeHead(output.status);
      response.end(output.binary || JSON.stringify(output.json));
    } catch (error) {
      console.error('MTR request failed:', error.name, error.message);
      response.writeHead(503, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ error: 'Serviço indisponível. Verifique a configuração do servidor.' }));
    }
  };
}
