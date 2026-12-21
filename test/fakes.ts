// In-memory stand-ins for Cloudflare KV and D1 so the handlers can be tested
// in Node. D1 is SQLite, so the D1 shim runs the real SQL on node:sqlite.
import { DatabaseSync } from 'node:sqlite';

export function fakeD1(): D1Database {
  const sqlite = new DatabaseSync(':memory:');
  const make = (sql: string, args: unknown[] = []) => {
    const stmt = {
      bind: (...a: unknown[]) => make(sql, a),
      async first<T>() {
        const row = sqlite.prepare(sql).get(...(args as never[]));
        return (row ?? null) as T | null;
      },
      async run() {
        const r = sqlite.prepare(sql).run(...(args as never[]));
        return { success: true, meta: { changes: Number(r.changes) }, results: [] };
      },
      async all<T>() {
        return { success: true, meta: {}, results: sqlite.prepare(sql).all(...(args as never[])) as T[] };
      },
    };
    return stmt;
  };
  let lock: Promise<void> = Promise.resolve();
  const db = {
    prepare: (sql: string) => make(sql),
    async batch(stmts: Array<{ run(): Promise<unknown> }>) {
      // D1 batches are transactions: all or nothing, one at a time.
      const prior = lock;
      let release!: () => void;
      lock = new Promise<void>((r) => (release = r));
      await prior;
      try {
        return await runBatch(stmts);
      } finally {
        release();
      }
    },
    exec: (sql: string) => sqlite.exec(sql),
  };
  async function runBatch(stmts: Array<{ run(): Promise<unknown> }>) {
      sqlite.exec('BEGIN');
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        sqlite.exec('COMMIT');
        return out;
      } catch (e) {
        sqlite.exec('ROLLBACK');
        throw e;
      }
  }
  return db as unknown as D1Database;
}


export function fakeKV(): KVNamespace & { store: Map<string, { v: Uint8Array; exp?: number }> } {
  const store = new Map<string, { v: Uint8Array; exp?: number }>();
  const kv = {
    store,
    async put(k: string, v: ArrayBuffer | Uint8Array, o?: { expiration?: number }) {
      store.set(k, { v: new Uint8Array(v instanceof Uint8Array ? v : new Uint8Array(v)), ...(o?.expiration ? { exp: o.expiration } : {}) });
    },
    async get(k: string, _t?: string) {
      const e = store.get(k);
      if (!e) return null;
      return e.v.slice().buffer;
    },
    async delete(k: string) {
      store.delete(k);
    },
  };
  return kv as never;
}
