// Mock DO+SQLite compartilhado: backing persistente; nova instancia sobre o
// mesmo backing simula reinicio. Interpreta o SQL do worker.
export function normalizeBacking(backing) {
  if (backing instanceof Map) backing = { claims: backing };
  backing.claims ??= new Map();
  backing.authorizations ??= new Map();
  backing.reservations ??= new Map();
  backing.sessions ??= new Map();
  return backing;
}
export function mockSql(backing) {
  backing = normalizeBacking(backing);
  return { backing, exec(sql, ...params) {
    if (sql.startsWith("CREATE")) return { rowsWritten: 0, toArray: () => [] };
    if (sql.startsWith("INSERT INTO mission_reservations")) {
      const [mission_id, authorization_id, run_id, sandbox_id, exec_id, plan_digest,
        config_digest, revision_sha, actions_json, descriptors_digest, created_at, updated_at] = params;
      if (backing.reservations.has(mission_id)) return { rowsWritten: 0, toArray: () => [] };
      backing.reservations.set(mission_id, { mission_id, authorization_id, run_id, sandbox_id,
        exec_id, plan_digest, config_digest, revision_sha, actions_json, descriptors_digest,
        next_idx: 0, blocked: 0, created_at, updated_at });
      return { rowsWritten: 1, toArray: () => [{ mission_id }] };
    }
    if (sql.startsWith("SELECT * FROM mission_reservations")) {
      const row = backing.reservations.get(params[0]);
      return { rowsWritten: 0, toArray: () => row ? [row] : [] };
    }
    if (sql.startsWith("UPDATE mission_reservations SET next_idx")) {
      const [next_idx, blocked, updated_at, mission_id] = params;
      const row = backing.reservations.get(mission_id);
      if (!row) return { rowsWritten: 0, toArray: () => [] };
      row.next_idx = next_idx; row.blocked = blocked; row.updated_at = updated_at;
      return { rowsWritten: 1, toArray: () => [{ mission_id }] };
    }
    if (sql.startsWith("UPDATE mission_reservations SET blocked")) {
      const [updated_at, mission_id] = params;
      const row = backing.reservations.get(mission_id);
      if (row) { row.blocked = 1; row.updated_at = updated_at; }
      return { rowsWritten: row ? 1 : 0, toArray: () => [] };
    }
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
      const [claim_key, authorization_id, mission_id, action, jti, exp, created_at, updated_at,
        sandbox_id, exec_id, run_id] = params;
      if (backing.claims.has(claim_key) || [...backing.claims.values()].some((r) => r.jti === jti))
        return { rowsWritten: 0, toArray: () => [] };
      backing.claims.set(claim_key, { claim_key, authorization_id, mission_id, action, jti,
        state: "consumed", exp, created_at, updated_at, provider_correlation: null, evidence: null,
        evidence_signature: null, receipt_envelope: null, receipt_signature: null,
        sandbox_id, exec_id, run_id });
      return { rowsWritten: 1, toArray: () => [{ claim_key, state: "consumed" }] };
    }
    if (sql.startsWith("UPDATE mission_claims")) {
      const [to, updated_at, corr, evidence, evidence_signature, receipt_envelope,
        receipt_signature, sandbox_id, exec_id, claim_key, ...from] = params;
      const row = backing.claims.get(claim_key);
      if (!row || !from.includes(row.state)) return { rowsWritten: 0, toArray: () => [] };
      row.state = to; row.updated_at = updated_at;
      if (corr !== null) row.provider_correlation = corr;
      if (evidence !== null) row.evidence = evidence;
      if (evidence_signature !== null) row.evidence_signature = evidence_signature;
      if (receipt_envelope !== null) row.receipt_envelope = receipt_envelope;
      if (receipt_signature !== null) row.receipt_signature = receipt_signature;
      if (sandbox_id !== null) row.sandbox_id = sandbox_id;
      if (exec_id !== null) row.exec_id = exec_id;
      return { rowsWritten: 1, toArray: () => [{ claim_key, state: to }] };
    }
    if (sql.startsWith("SELECT state")) {
      const row = backing.claims.get(params[0]);
      return { rowsWritten: 0, toArray: () => row ? [{ state: row.state,
        provider_correlation: row.provider_correlation, evidence: row.evidence,
        evidence_signature: row.evidence_signature, receipt_envelope: row.receipt_envelope,
        receipt_signature: row.receipt_signature, sandbox_id: row.sandbox_id,
        exec_id: row.exec_id, run_id: row.run_id }] : [] };
    }
    if (sql.startsWith("INSERT INTO sessions")) {
      const [token_hash, refresh_hash, identity, user_id, session_id, sandbox_id, exec_id,
        mission_id, authorization_id, created_at, updated_at] = params;
      if (backing.sessions.has(token_hash)) return { rowsWritten: 0, toArray: () => [] };
      backing.sessions.set(token_hash, { token_hash, refresh_hash, identity, user_id, session_id,
        sandbox_id, exec_id, state: "open", mission_id, authorization_id, created_at, updated_at });
      return { rowsWritten: 1, toArray: () => [{ token_hash }] };
    }
    if (sql.startsWith("SELECT * FROM sessions WHERE refresh_hash")) {
      const row = [...backing.sessions.values()].find((r) => r.refresh_hash === params[0]);
      return { rowsWritten: 0, toArray: () => row ? [row] : [] };
    }
    if (sql.startsWith("SELECT * FROM sessions WHERE token_hash")) {
      const row = backing.sessions.get(params[0]);
      return { rowsWritten: 0, toArray: () => row ? [row] : [] };
    }
    if (sql.startsWith("UPDATE sessions")) {
      const [to, updated_at, token_hash, identity] = params;
      const row = backing.sessions.get(token_hash);
      if (!row || row.identity !== identity) return { rowsWritten: 0, toArray: () => [] };
      row.state = to; row.updated_at = updated_at;
      return { rowsWritten: 1, toArray: () => [{ token_hash, state: to }] };
    }
    throw new Error(`SQL nao simulado: ${sql}`);
  } };
}
export function mockNamespace(AntiReplayDO, backing = {}, env = {}) {
  backing = normalizeBacking(backing);
  return { backing, claims: backing.claims, authorizations: backing.authorizations,
    reservations: backing.reservations, sessions: backing.sessions,
    idFromName: (n) => n,
    get: () => ({ fetch: (url, init) => new AntiReplayDO(
      { storage: { sql: mockSql(backing), transactionSync: (fn) => fn() } }, env)
      .fetch(new Request(url, init)) }) };
}
