// Mock DO+SQLite compartilhado: backing = tabela persistente; nova instancia
// sobre o mesmo backing simula reinicio. Interpreta apenas o SQL do worker.
export function mockSql(backing) {
  return { exec(sql, ...params) {
    if (sql.startsWith("CREATE")) return { rowsWritten: 0, toArray: () => [] };
    if (sql.startsWith("INSERT INTO mission_claims")) {
      const [claim_key, authorization_id, mission_id, action, jti, exp, created_at, updated_at] = params;
      if (backing.has(claim_key) || [...backing.values()].some((r) => r.jti === jti))
        return { rowsWritten: 0, toArray: () => [] };
      backing.set(claim_key, { claim_key, authorization_id, mission_id, action, jti,
        state: "consumed", exp, created_at, updated_at, provider_correlation: null, evidence: null });
      return { rowsWritten: 1, toArray: () => [{ claim_key, state: "consumed" }] };
    }
    if (sql.startsWith("UPDATE mission_claims")) {
      const [to, updated_at, corr, evidence, claim_key, ...from] = params;
      const row = backing.get(claim_key);
      if (!row || !from.includes(row.state)) return { rowsWritten: 0, toArray: () => [] };
      row.state = to; row.updated_at = updated_at;
      if (corr !== null) row.provider_correlation = corr;
      if (evidence !== null) row.evidence = evidence;
      return { rowsWritten: 1, toArray: () => [{ claim_key, state: to }] };
    }
    if (sql.startsWith("SELECT state")) {
      const row = backing.get(params[0]);
      return { rowsWritten: 0, toArray: () => row ? [{ state: row.state, provider_correlation: row.provider_correlation }] : [] };
    }
    throw new Error(`SQL nao simulado: ${sql}`);
  } };
}
export function mockNamespace(AntiReplayDO, backing = new Map()) {
  return { backing, idFromName: (n) => n,
    get: () => ({ fetch: (url, init) => new AntiReplayDO(
      { storage: { sql: mockSql(backing), transactionSync: (fn) => fn() } }, {})
      .fetch(new Request(url, init)) }) };
}
