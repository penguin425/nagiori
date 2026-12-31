// Local D1 adapter over Node 24 SQLite. Preserve all-or-nothing batch semantics.
export function d1(sql) {
  return {
    prepare(query) {
      const stmt = sql.prepare(query);
      return {
        all: () => ({ results: stmt.all() }),
        bind(...args) {
          if (query.includes("?1")) {
            args = [Object.fromEntries(args.map((arg, i) => [i + 1, arg]))];
          }
          return {
            first: () => stmt.get(...args),
            run: () => stmt.run(...args),
            all: () => ({ results: stmt.all(...args) }),
            execute: () => stmt.columns().length ? { results: stmt.all(...args) } : { meta: stmt.run(...args) },
          };
        },
      };
    },
    batch(commands) {
      sql.exec("BEGIN");
      try {
        const results = commands.map(c => c.execute());
        sql.exec("COMMIT");
        return results;
      } catch (error) {
        sql.exec("ROLLBACK");
        throw error;
      }
    },
  };
}
