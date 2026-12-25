// A tiny Cloudflare D1 compatible wrapper around node:sqlite, so the same
// application code runs on Workers and on a plain Node.js server.

import { DatabaseSync } from "node:sqlite";

const norm = (v) => (v === undefined ? null : typeof v === "boolean" ? (v ? 1 : 0) : v);
const returnsRows = (sql) => /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql);

export function openD1(file = ":memory:") {
  const db = new DatabaseSync(file);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 3000; PRAGMA synchronous = NORMAL;");
  const cache = new Map();
  const prepare = (sql) => {
    let st = cache.get(sql);
    if (!st) {
      st = db.prepare(sql);
      cache.set(sql, st);
    }
    return st;
  };

  class Statement {
    constructor(sql, args = []) {
      this.sql = sql;
      this.args = args;
    }
    bind(...args) {
      return new Statement(this.sql, args.map(norm));
    }
    _exec() {
      const st = prepare(this.sql);
      if (returnsRows(this.sql)) return { success: true, results: st.all(...this.args).map((r) => ({ ...r })), meta: {} };
      const r = st.run(...this.args);
      return { success: true, results: [], meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
    }
    async all() {
      return this._exec();
    }
    async run() {
      return this._exec();
    }
    async first(column) {
      const row = this._exec().results[0];
      if (row === undefined) return null;
      return column ? row[column] : row;
    }
    async raw() {
      return this._exec().results.map((r) => Object.values(r));
    }
  }

  return {
    prepare: (sql) => new Statement(sql),
    async batch(statements) {
      db.exec("BEGIN");
      try {
        const out = statements.map((s) => s._exec());
        db.exec("COMMIT");
        return out;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    },
    async exec(sql) {
      db.exec(sql);
      return { count: 1 };
    },
    close() {
      db.close();
    },
  };
}
