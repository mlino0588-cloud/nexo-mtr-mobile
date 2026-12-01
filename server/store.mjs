import { get, put, BlobNotFoundError, BlobPreconditionFailedError } from '@vercel/blob';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';

export const fresh = () => ({
  version: 2,
  users: {},
  usernames: {},
  loginAttempts: {},
  registrations: [],
  claimAttempts: [],
});

function normalized(value) {
  const state = value && typeof value === 'object' ? value : fresh();
  state.version = 2;
  state.users ||= {};
  state.usernames ||= {};
  state.loginAttempts ||= {};
  if (!Array.isArray(state.registrations)) state.registrations = [];
  if (!Array.isArray(state.claimAttempts)) state.claimAttempts = [];
  return state;
}

export class BlobStore {
  async load() {
    try {
      const response = await get('mtr/state.json', { access: 'private', useCache: false });
      if (!response) return { state: fresh(), etag: null };
      return {
        state: normalized(JSON.parse(await new Response(response.stream).text())),
        etag: response.blob.etag,
      };
    } catch (error) {
      if (error instanceof BlobNotFoundError) return { state: fresh(), etag: null };
      throw error;
    }
  }

  async read() {
    return (await this.load()).state;
  }

  async transact(operation) {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const { state, etag } = await this.load();
      const result = await operation(state);
      try {
        await put('mtr/state.json', JSON.stringify(state), {
          access: 'private',
          addRandomSuffix: false,
          allowOverwrite: Boolean(etag),
          ...(etag ? { ifMatch: etag } : {}),
          contentType: 'application/json',
        });
        return result;
      } catch (error) {
        const concurrent = error instanceof BlobPreconditionFailedError
          || (!etag && /already exists/i.test(error.message));
        if (!concurrent) throw error;
      }
    }
    throw new Error('Concurrent update, retry');
  }
}

export class LocalStore {
  constructor(path = 'data/state.json') {
    this.path = path;
    this.chain = Promise.resolve();
  }

  async read() {
    try {
      return normalized(JSON.parse(await readFile(this.path, 'utf8')));
    } catch (error) {
      if (error.code === 'ENOENT') return fresh();
      throw error;
    }
  }

  async transact(operation) {
    const work = this.chain.then(async () => {
      const state = await this.read();
      const result = await operation(state);
      await mkdir('data', { recursive: true, mode: 0o700 });
      await writeFile(this.path + '.tmp', JSON.stringify(state), { mode: 0o600 });
      await rename(this.path + '.tmp', this.path);
      return result;
    });
    this.chain = work.catch(() => {});
    return work;
  }
}

export class MemoryStore {
  constructor() {
    this.state = fresh();
    this.chain = Promise.resolve();
  }

  async read() {
    return structuredClone(this.state);
  }

  async transact(operation) {
    const work = this.chain.then(async () => {
      const state = structuredClone(this.state);
      const result = await operation(state);
      this.state = state;
      return result;
    });
    this.chain = work.catch(() => {});
    return work;
  }
}
