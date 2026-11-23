import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, chmodSync } from 'node:fs';
import { dirname } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
const hash = (v: string) => createHash('sha256').update(v).digest('hex');
/** One local operator, persistent disk. Never use on ephemeral/multi-instance platforms. */
export class SqliteStore {
  readonly db: DatabaseSync;
  constructor(path: string) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    if (path !== ':memory:') chmodSync(path, 0o600);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS oauth (key TEXT PRIMARY KEY,value TEXT NOT NULL,expires INTEGER);
      CREATE TABLE IF NOT EXISTS sends (key TEXT PRIMARY KEY,payload_hash TEXT NOT NULL,state TEXT NOT NULL,result TEXT);
      CREATE TABLE IF NOT EXISTS limits (key TEXT PRIMARY KEY,count INTEGER NOT NULL,expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS upload_meta (id TEXT PRIMARY KEY, owner TEXT NOT NULL, account TEXT NOT NULL, filename TEXT NOT NULL, content_type TEXT NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS upload_chunks (upload_id TEXT NOT NULL, part INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(upload_id,part));`);
  }
  private transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      this.db.exec('COMMIT');
      return value;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }
  async save(key: string, value: unknown, ttl?: number) {
    this.db
      .prepare('INSERT OR REPLACE INTO oauth VALUES (?,?,?)')
      .run(hash(key), JSON.stringify(value), ttl ? Date.now() + ttl * 1000 : null);
  }
  async get(key: string) {
    const row = this.db.prepare('SELECT value,expires FROM oauth WHERE key=?').get(hash(key));
    return !row || (row.expires !== null && Number(row.expires) <= Date.now())
      ? null
      : JSON.parse(String(row.value));
  }
  async delete(key: string) {
    this.db.prepare('DELETE FROM oauth WHERE key=?').run(hash(key));
  }
  async take(key: string) {
    return this.transaction(() => {
      const row = this.db.prepare('SELECT value,expires FROM oauth WHERE key=?').get(hash(key));
      this.db.prepare('DELETE FROM oauth WHERE key=?').run(hash(key));
      return !row || (row.expires !== null && Number(row.expires) <= Date.now())
        ? null
        : JSON.parse(String(row.value));
    });
  }
  async cleanup() {
    this.db.prepare('DELETE FROM oauth WHERE expires IS NOT NULL AND expires<=?').run(Date.now());
    this.db.prepare('DELETE FROM limits WHERE expires<=?').run(Date.now());
    this.transaction(() => {
      this.db
        .prepare(
          'DELETE FROM upload_chunks WHERE upload_id IN (SELECT id FROM upload_meta WHERE expires<=?)',
        )
        .run(Date.now());
      this.db.prepare('DELETE FROM upload_meta WHERE expires<=?').run(Date.now());
    });
  }
  createUpload(
    owner: string,
    account: string,
    filename: string,
    contentType: string,
    size: number,
    digest: string,
  ) {
    return this.transaction(() => {
      const used = this.db
        .prepare(
          'SELECT count(*) AS n, coalesce(sum(size),0) AS bytes FROM upload_meta WHERE owner=? AND expires>?',
        )
        .get(hash(owner), Date.now())!;
      if (Number(used.n) >= 8 || Number(used.bytes) + size > 48 * 1024 * 1024)
        throw Error('Upload quota exceeded');
      const id = randomUUID();
      const expires = Date.now() + 7 * 24 * 60 * 60 * 1000;
      this.db
        .prepare('INSERT INTO upload_meta VALUES (?,?,?,?,?,?,?,?)')
        .run(id, hash(owner), account, filename, contentType, size, digest, expires);
      return { uploadId: id, chunkBytes: 262144, expiresAt: new Date(expires).toISOString() };
    });
  }
  private upload(owner: string, account: string, id: string) {
    const m = this.db
      .prepare('SELECT * FROM upload_meta WHERE id=? AND owner=? AND account=? AND expires>?')
      .get(id, hash(owner), account, Date.now());
    if (!m) throw Error('Upload not found or expired');
    return m;
  }
  putUploadChunk(owner: string, account: string, id: string, part: number, data: Buffer) {
    return this.transaction(() => {
      const m = this.upload(owner, account, id),
        size = Number(m.size),
        total = Math.ceil(size / 262144);
      if (part < 0 || part >= total || data.length !== Math.min(262144, size - part * 262144))
        throw Error('Invalid chunk size or index');
      const prior = this.db
        .prepare('SELECT data FROM upload_chunks WHERE upload_id=? AND part=?')
        .get(id, part);
      if (prior) {
        if (!Buffer.from(prior.data as Uint8Array).equals(data))
          throw Error('Chunk differs from existing chunk');
        return { stored: true, replayed: true, part };
      }
      this.db.prepare('INSERT INTO upload_chunks VALUES (?,?,?)').run(id, part, data);
      return { stored: true, replayed: false, part };
    });
  }
  readUpload(owner: string, account: string, id: string) {
    const m = this.upload(owner, account, id),
      size = Number(m.size),
      total = Math.ceil(size / 262144);
    const chunks = this.db
      .prepare('SELECT part,data FROM upload_chunks WHERE upload_id=? ORDER BY part')
      .all(id);
    if (chunks.length !== total || chunks.some((r, i) => Number(r.part) !== i))
      throw Error('Upload incomplete');
    const content = Buffer.concat(chunks.map((r) => Buffer.from(r.data as Uint8Array)));
    if (content.length !== size || createHash('sha256').update(content).digest('hex') !== m.digest)
      throw Error('Upload checksum mismatch');
    return {
      filename: String(m.filename),
      contentType: String(m.content_type),
      base64: content.toString('base64'),
    };
  }
  async claim(key: string, payloadHash: string) {
    return this.transaction(() => {
      const row = this.db.prepare('SELECT * FROM sends WHERE key=?').get(hash(key));
      if (row) {
        if (row.payload_hash !== payloadHash)
          throw Error('Idempotency key already used for a different message');
        return {
          fresh: false,
          state: String(row.state),
          result: row.result ? JSON.parse(String(row.result)) : undefined,
        };
      }
      this.db
        .prepare('INSERT INTO sends VALUES (?,?,?,NULL)')
        .run(hash(key), payloadHash, 'in_progress');
      return { fresh: true, state: 'in_progress' };
    });
  }
  async finish(key: string, state: string, result: unknown) {
    const update = this.db
      .prepare('UPDATE sends SET state=?,result=? WHERE key=?')
      .run(state, JSON.stringify(result), hash(key));
    if (update.changes !== 1) throw Error('Send claim not found');
  }
  async limit(principal: string, action: string, max: number, seconds: number) {
    const window = Math.floor(Date.now() / (seconds * 1000)),
      key = hash(`${principal}:${action}:${window}`);
    this.transaction(() => {
      const count = Number(
        this.db.prepare('SELECT count FROM limits WHERE key=?').get(key)?.count ?? 0,
      );
      if (count >= max) throw Error('Rate limit reached; retry later');
      this.db
        .prepare('INSERT OR REPLACE INTO limits VALUES (?,?,?)')
        .run(key, count + 1, (window + 2) * seconds * 1000);
    });
  }
  async terminate() {
    this.db.close();
  }
}
