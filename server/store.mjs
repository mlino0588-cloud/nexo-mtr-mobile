import { get, put, del, BlobNotFoundError, BlobPreconditionFailedError } from '@vercel/blob';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';

const emptyIndex = () => ({ version: 3, usernames: {}, registrations: [] });
const normalizeIndex = value => ({
  version: 3,
  usernames: value?.usernames && typeof value.usernames === 'object' ? value.usernames : {},
  registrations: Array.isArray(value?.registrations) ? value.registrations : [],
});

async function blobLoad(path, fallback) {
  try {
    const response = await get(path, { access: 'private', useCache: false });
    if (!response) return { value: structuredClone(fallback), etag: null };
    return {
      value: JSON.parse(await new Response(response.stream).text()),
      etag: response.blob.etag,
    };
  } catch (error) {
    if (error instanceof BlobNotFoundError) return { value: structuredClone(fallback), etag: null };
    throw error;
  }
}

async function blobTransaction(path, fallback, operation, create = true) {
  for (let attempt = 0; attempt < 12; attempt += 1) {
    const { value, etag } = await blobLoad(path, fallback);
    if (!etag && !create) throw new Error('Registro não encontrado');
    const result = await operation(value);
    try {
      await put(path, JSON.stringify(value), {
        access: 'private',
        addRandomSuffix: false,
        allowOverwrite: Boolean(etag),
        ...(etag ? { ifMatch: etag } : {}),
        contentType: 'application/json',
        cacheControlMaxAge: 60,
      });
      return result;
    } catch (error) {
      const concurrent = error instanceof BlobPreconditionFailedError
        || (!etag && /already exists/i.test(error.message));
      if (!concurrent) throw error;
      await new Promise(resolve => setTimeout(resolve, 20 + Math.floor(Math.random() * 80)));
    }
  }
  throw new Error('Atualização concorrente excedeu o limite');
}

export class BlobStore {
  indexPath = 'mtr-v3/index.json';

  userPath(id) {
    if (!/^[a-f0-9]{24}$/.test(id)) throw new Error('Identificador inválido');
    return `mtr-v3/users/${id}.json`;
  }

  pairPath(hash) {
    if (!/^[a-f0-9]{64}$/.test(hash)) throw new Error('Código inválido');
    return `mtr-v3/pairs/${hash}.json`;
  }

  async readIndex() {
    const loaded = await blobLoad(this.indexPath, emptyIndex());
    return normalizeIndex(loaded.value);
  }

  async transactIndex(operation) {
    return blobTransaction(this.indexPath, emptyIndex(), async index => {
      const normalized = normalizeIndex(index);
      Object.assign(index, normalized);
      return operation(index);
    });
  }

  async readUser(id) {
    const loaded = await blobLoad(this.userPath(id), null);
    return loaded.etag ? loaded.value : null;
  }

  async transactUser(id, operation) {
    const userPath = this.userPath(id);
    const lockPath = `mtr-v3/locks/${id}.json`;
    for (let attempt = 0; attempt < 40; attempt += 1) {
      let lock;
      try {
        lock = await put(lockPath, JSON.stringify({ expires: Date.now() + 30000 }), {
          access: 'private',
          addRandomSuffix: false,
          allowOverwrite: false,
          contentType: 'application/json',
          cacheControlMaxAge: 60,
          ttlDays: 1,
        });
      } catch (error) {
        const busy = error instanceof BlobPreconditionFailedError || /already exists/i.test(error.message);
        if (!busy) throw error;
        const current = await blobLoad(lockPath, null);
        if (current.etag && current.value?.expires < Date.now()) {
          await del(lockPath, { ifMatch: current.etag }).catch(() => {});
        }
        await new Promise(resolve => setTimeout(resolve, 60 + Math.floor(Math.random() * 140)));
        continue;
      }

      try {
        const loaded = await blobLoad(userPath, null);
        if (!loaded.etag || !loaded.value) throw new Error('Registro não encontrado');
        const result = await operation(loaded.value);
        await put(userPath, JSON.stringify(loaded.value), {
          access: 'private',
          addRandomSuffix: false,
          allowOverwrite: true,
          contentType: 'application/json',
          cacheControlMaxAge: 60,
        });
        return result;
      } finally {
        await del(lockPath, { ifMatch: lock.etag }).catch(() => {});
      }
    }
    throw new Error('Conta ocupada por tempo demais');
  }

  async createUser(key, id, user, timestamp) {
    await put(this.userPath(id), JSON.stringify(user), {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite: false,
      contentType: 'application/json',
      cacheControlMaxAge: 60,
    });
    try {
      const result = await this.transactIndex(index => {
        index.registrations = index.registrations.filter(value => value > timestamp - 3600);
        if (index.registrations.length >= 20) return { status: 429, error: 'Muitos cadastros. Tente novamente mais tarde.' };
        if (Object.keys(index.usernames).length >= 500) return { status: 503, error: 'Limite de contas atingido.' };
        if (index.usernames[key]) return { status: 409, error: 'Este usuário já existe.' };
        index.usernames[key] = id;
        index.registrations.push(timestamp);
        return { status: 200 };
      });
      if (result.status !== 200) await del(this.userPath(id));
      return result;
    } catch (error) {
      await del(this.userPath(id)).catch(() => {});
      throw error;
    }
  }

  async savePair(hash, record) {
    await put(this.pairPath(hash), JSON.stringify(record), {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite: false,
      contentType: 'application/json',
      cacheControlMaxAge: 60,
      ttlDays: 1,
    });
  }

  async claimPair(hash, timestamp) {
    const path = this.pairPath(hash);
    const loaded = await blobLoad(path, null);
    if (!loaded.etag || !loaded.value || loaded.value.expires <= timestamp) {
      if (loaded.etag) await del(path, { ifMatch: loaded.etag }).catch(() => {});
      return null;
    }
    try {
      await del(path, { ifMatch: loaded.etag });
      return loaded.value;
    } catch (error) {
      if (error instanceof BlobPreconditionFailedError || error instanceof BlobNotFoundError) return null;
      throw error;
    }
  }
}

export class MemoryStore {
  constructor() {
    this.state = { ...emptyIndex(), users: {}, pairs: {} };
    this.chains = new Map();
  }

  queue(key, operation) {
    const previous = this.chains.get(key) || Promise.resolve();
    const work = previous.then(operation);
    this.chains.set(key, work.catch(() => {}));
    return work;
  }

  async readIndex() {
    return structuredClone({ version: 3, usernames: this.state.usernames, registrations: this.state.registrations });
  }

  async transactIndex(operation) {
    return this.queue('index', async () => operation(this.state));
  }

  async readUser(id) {
    return this.state.users[id] ? structuredClone(this.state.users[id]) : null;
  }

  async transactUser(id, operation) {
    return this.queue(`user:${id}`, async () => {
      if (!this.state.users[id]) throw new Error('Registro não encontrado');
      return operation(this.state.users[id]);
    });
  }

  async createUser(key, id, user, timestamp) {
    return this.queue('index', async () => {
      this.state.registrations = this.state.registrations.filter(value => value > timestamp - 3600);
      if (this.state.registrations.length >= 20) return { status: 429, error: 'Muitos cadastros. Tente novamente mais tarde.' };
      if (Object.keys(this.state.usernames).length >= 500) return { status: 503, error: 'Limite de contas atingido.' };
      if (this.state.usernames[key]) return { status: 409, error: 'Este usuário já existe.' };
      this.state.users[id] = structuredClone(user);
      this.state.usernames[key] = id;
      this.state.registrations.push(timestamp);
      return { status: 200 };
    });
  }

  async savePair(hash, record) {
    if (this.state.pairs[hash]) throw new Error('Código duplicado');
    this.state.pairs[hash] = structuredClone(record);
  }

  async claimPair(hash, timestamp) {
    const record = this.state.pairs[hash];
    delete this.state.pairs[hash];
    return record?.expires > timestamp ? structuredClone(record) : null;
  }
}

export class LocalStore extends MemoryStore {
  constructor(path = 'data/state-v3.json') {
    super();
    this.path = path;
    this.loaded = false;
  }

  async ensureLoaded() {
    if (this.loaded) return;
    try {
      const value = JSON.parse(await readFile(this.path, 'utf8'));
      this.state = { ...emptyIndex(), users: {}, pairs: {}, ...value };
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    this.loaded = true;
  }

  async persist() {
    await mkdir('data', { recursive: true, mode: 0o700 });
    await writeFile(this.path + '.tmp', JSON.stringify(this.state), { mode: 0o600 });
    await rename(this.path + '.tmp', this.path);
  }

  async queue(key, operation) {
    await this.ensureLoaded();
    const result = await super.queue(key, operation);
    await this.persist();
    return result;
  }

  async readIndex() {
    await this.ensureLoaded();
    return super.readIndex();
  }

  async readUser(id) {
    await this.ensureLoaded();
    return super.readUser(id);
  }
}
