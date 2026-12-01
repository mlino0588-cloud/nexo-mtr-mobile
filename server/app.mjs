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

const fail = (status, message) => ({ status, json: { error: message } });
const ok = json => ({ status: 200, json });

const emptyUser = account => ({
  account,
  session: null,
  loginAttempts: [],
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

function parseBrowserToken(request) {
  const raw = (request.headers.cookie || '').split(';')
    .map(value => value.trim())
    .find(value => value.startsWith('mtr_session='))
    ?.slice(12);
  if (!raw) return null;
  const split = raw.indexOf('.');
  return split < 1 ? null : { id: raw.slice(0, split), token: raw.slice(split + 1) };
}

function parseAgentToken(request) {
  const raw = String(request.headers.authorization || '').replace(/^Bearer /, '');
  const split = raw.indexOf('.');
  return split < 1 ? null : { id: raw.slice(0, split), token: raw.slice(split + 1) };
}

function validSession(user, token) {
  return user?.session?.expires > now() && equal(digest(token), user.session.hash);
}

function validRole(user, token, role) {
  const hash = role === 'relay' ? user?.relayHash : user?.agentHash;
  return Boolean(hash && equal(digest(token), hash));
}

async function browserSession(request, store) {
  const parsed = parseBrowserToken(request);
  if (!parsed) return null;
  const user = await store.readUser(parsed.id);
  return validSession(user, parsed.token) ? { ...parsed, user } : null;
}

async function tokenUser(request, store, role) {
  const parsed = parseAgentToken(request);
  if (!parsed) return null;
  const user = await store.readUser(parsed.id);
  return validRole(user, parsed.token, role) ? { ...parsed, user } : null;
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
  user.loginAttempts ||= [];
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
        const auth = await tokenUser(request, store, 'agent');
        if (!auth) output = fail(401, 'Não autorizado');
        else if (body.length < 4 || body[0] !== 255 || body[1] !== 216) output = fail(400, 'JPEG inválido');
        else {
          output = await store.transactUser(auth.id, user => {
            if (!validRole(user, auth.token, 'agent')) return fail(401, 'Token revogado');
            user.screen = { at: now(), data: body.toString('base64') };
            return ok({ saved: true });
          });
        }
      } else if (path === '/api/screenshot' && request.method === 'GET') {
        const auth = await browserSession(request, store);
        const screen = auth?.user.screen;
        output = !auth
          ? fail(401, 'Não autorizado')
          : !screen || now() - screen.at > 60
            ? fail(404, 'Captura indisponível ou expirada')
            : { status: 200, binary: Buffer.from(screen.data, 'base64'), jpeg: true };
      } else if ((path === '/agent' || path === '/relay') && request.method === 'POST') {
        const role = path === '/agent' ? 'agent' : 'relay';
        const auth = await tokenUser(request, store, role);
        if (!auth) output = fail(401, 'Acesso não autorizado');
        else {
          let report;
          try {
            report = decodeReport(body);
          } catch {
            output = fail(400, 'Frame inválido');
          }
          if (report) {
            output = await store.transactUser(auth.id, user => {
              if (!validRole(user, auth.token, role)) return fail(401, 'Token revogado');
              trimUser(user);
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
        const index = await store.readIndex();
        output = ok({ ready: true, registrationOpen: Object.keys(index.usernames).length < 500 });
      } else if (path === '/api/state' && request.method === 'GET') {
        const auth = await browserSession(request, store);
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
          const codeHash = digest(normalizeCode(data.code));
          const pair = await store.claimPair(codeHash, now());
          if (!pair) output = fail(404, 'Código inválido ou expirado');
          else {
            output = await store.transactUser(pair.id, user => {
              if (user.pairExpires <= now() || !equal(user.pairCodeHash, codeHash)) return fail(404, 'Código inválido ou expirado');
              const agent = secret();
              const relay = secret();
              user.agentHash = digest(agent);
              user.relayHash = digest(relay);
              user.pairCodeHash = null;
              user.pairExpires = 0;
              user.seen = 0;
              user.relaySeen = 0;
              user.commands = [];
              user.inflight = {};
              return ok({
                config: {
                  server: origin,
                  token: pair.id + '.' + agent,
                  allowShutdown: false,
                  allowScreenshot: false,
                  apps: [],
                },
                deviceId: user.account.deviceId,
              });
            });
          }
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
              const id = randomBytes(12).toString('hex');
              const account = {
                username,
                ...await hashPassword(password),
                deviceId: secret().slice(0, 12),
              };
              const created = await store.createUser(key, id, emptyUser(account), now());
              output = created.status === 200 ? ok({ created: true }) : fail(created.status, created.error);
            }
          } else if (path === '/api/login') {
            const key = normalizeUsername(data.username);
            const index = await store.readIndex();
            const id = index.usernames[key];
            const user = id ? await store.readUser(id) : null;
            const attempts = (user?.loginAttempts || []).filter(value => value > now() - 900);
            if (attempts.length >= 5) output = fail(429, 'Muitas tentativas. Aguarde 15 minutos');
            else if (!user || !await verify(data.password, user.account)) {
              if (user) await store.transactUser(id, current => {
                current.loginAttempts = (current.loginAttempts || []).filter(value => value > now() - 900);
                current.loginAttempts.push(now());
                return null;
              });
              output = fail(401, 'Usuário ou senha incorretos');
            } else {
              const token = secret();
              output = await store.transactUser(id, current => {
                current.session = { hash: digest(token), expires: now() + 7 * 86400 };
                current.loginAttempts = [];
                return {
                  ...ok({ loggedIn: true }),
                  cookie: cookie(id + '.' + token, 7 * 86400, secure),
                };
              });
            }
          } else {
            const auth = await browserSession(request, store);
            if (!auth) output = fail(401, 'Sessão expirada');
            else {
              output = await store.transactUser(auth.id, async user => {
                if (!validSession(user, auth.token)) return fail(401, 'Sessão expirada');
                trimUser(user);
                if (path === '/api/logout') {
                  user.session = null;
                  return { ...ok({ loggedOut: true }), cookie: cookie('', 0, secure) };
                }
                if (path === '/api/pair') {
                  if (!await verify(data.password, user.account)) return fail(403, 'Confirme sua senha');
                  if (now() - user.lastPair < 30) return fail(429, 'Aguarde alguns segundos para gerar outro código');
                  const code = pairingCode();
                  const codeHash = digest(code);
                  user.pairCodeHash = codeHash;
                  user.pairExpires = now() + 600;
                  user.lastPair = now();
                  await store.savePair(codeHash, { id: auth.id, expires: user.pairExpires });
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
