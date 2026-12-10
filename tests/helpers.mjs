// Mock DO+SQLite compartilhado: backing = {claims, authorizations} persistente;
// nova instancia sobre o mesmo backing simula reinicio. Interpreta o SQL do worker.
export function mockSql(backing) {
  if (backing instanceof Map) backing = { claims: backing, authorizations: new Map() };
  return { backing, exec(sql, ...params) {
    if (sql.startsWith("CREATE")) return { rowsWritten: 0, toArray: () => [] };
    if (sql.startsWith("INSERT INTO mission_authorizations")) {
      const [authorization_id, mission_id, plan_digest, config_digest, revision_sha, created_at] = params;
      if (backing.authorizations.has(authorization_id)) return { rowsWritten: 0, toArray: () => [] };
      backing.authorizations.set(authorization_id,
        { authorization_id, mission_id, plan_digest, config_digest, revision_sha, created_at });
      return { rowsWritten: 1, toArray: () => [{ authorization_id }] };
    }
    if (sql.startsWith("SELECT mission_id, plan_digest")) {
      const row = backing.authorizations.get(params[0]);
      return { rowsWritten: 0, toArray: () => row ? [row] : [] };
    }
    if (sql.startsWith("INSERT INTO mission_claims")) {
      const [claim_key, authorization_id, mission_id, action, jti, exp, created_at, updated_at] = params;
      if (backing.claims.has(claim_key) || [...backing.claims.values()].some((r) => r.jti === jti))
        return { rowsWritten: 0, toArray: () => [] };
      backing.claims.set(claim_key, { claim_key, authorization_id, mission_id, action, jti,
        state: "consumed", exp, created_at, updated_at, provider_correlation: null, evidence: null,
        receipt_envelope: null, receipt_signature: null, sandbox_id: null, exec_id: null });
      return { rowsWritten: 1, toArray: () => [{ claim_key, state: "consumed" }] };
    }
    if (sql.startsWith("UPDATE mission_claims")) {
      const [to, updated_at, corr, evidence, receipt_envelope, receipt_signature,
        sandbox_id, exec_id, claim_key, ...from] = params;
      const row = backing.claims.get(claim_key);
      if (!row || !from.includes(row.state)) return { rowsWritten: 0, toArray: () => [] };
      row.state = to; row.updated_at = updated_at;
      if (corr !== null) row.provider_correlation = corr;
      if (evidence !== null) row.evidence = evidence;
      if (receipt_envelope !== null) row.receipt_envelope = receipt_envelope;
      if (receipt_signature !== null) row.receipt_signature = receipt_signature;
      if (sandbox_id !== null) row.sandbox_id = sandbox_id;
      if (exec_id !== null) row.exec_id = exec_id;
      return { rowsWritten: 1, toArray: () => [{ claim_key, state: to }] };
    }
    if (sql.startsWith("SELECT state")) {
      const row = backing.claims.get(params[0]);
      return { rowsWritten: 0, toArray: () => row ? [{ state: row.state,
        provider_correlation: row.provider_correlation, receipt_envelope: row.receipt_envelope,
        receipt_signature: row.receipt_signature, sandbox_id: row.sandbox_id,
        exec_id: row.exec_id }] : [] };
    }
    throw new Error(`SQL nao simulado: ${sql}`);
  } };
}
export function mockNamespace(AntiReplayDO, backing = { claims: new Map(), authorizations: new Map() }, env = {}) {
  if (backing instanceof Map) backing = { claims: backing, authorizations: new Map() };
  return { backing, claims: backing.claims, authorizations: backing.authorizations,
    idFromName: (n) => n,
    get: () => ({ fetch: (url, init) => new AntiReplayDO(
      { storage: { sql: mockSql(backing), transactionSync: (fn) => fn() } }, env)
      .fetch(new Request(url, init)) }) };
}
