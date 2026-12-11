// Gateway custodiante candidato #524 (NAO publicado). Correcao 7593335569 item 3:
// intencao Ed25519 de autoridade externa separada (so chave publica aqui),
// uso unico duravel por autorizacao+missao+acao no DO SQLite, recibo obrigatorio
// assinado por autoridade de recibo distinta (chave privada so neste dominio),
// corpo Auth nunca entra em recibo/log. Sem chave/binding: fail-closed antes do upstream.
import { GATEWAY_URL, b64urlJson, canonicalJson, parseB64urlJson, requestDigest, sha256Hex,
  signEd25519, validateIntentionSchema, validateReservationSchema, verifyEd25519, eligibleOutcome } from "../authority.mjs";

const HOST = "jdwddzodccebgaskzpnd.supabase.co";
const EXATAS = new Set([
  "POST /auth/v1/token?grant_type=password",
  "GET /auth/v1/user",
  "POST /auth/v1/logout?scope=local",
  "POST /auth/v1/token?grant_type=refresh_token",
]);
const FILTROS = {
  "/rest/v1/organization_members": new Set(["select", "user_id", "status", "organization_id"]),
  "/rest/v1/channel_connections": new Set(["select", "organization_id"]),
};
const SELECT_OK = {
  "/rest/v1/organization_members": new Set(["organization_id"]),
  "/rest/v1/channel_connections": new Set(["organization_id", "token_secret_ref"]),
};
const DO_NOME = "agencia-hml-524-anti-replay";

export class AntiReplayDO {
  constructor(ctx, env) {
    this.ctx = ctx; this.env = env; this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mission_authorizations (
      authorization_id TEXT PRIMARY KEY, mission_id TEXT NOT NULL, plan_digest TEXT NOT NULL,
      config_digest TEXT NOT NULL, revision_sha TEXT NOT NULL, created_at INTEGER NOT NULL)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mission_claims (
      claim_key TEXT PRIMARY KEY, authorization_id TEXT NOT NULL, mission_id TEXT NOT NULL,
      action TEXT NOT NULL, jti TEXT NOT NULL UNIQUE, state TEXT NOT NULL,
      exp INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      provider_correlation TEXT, evidence TEXT, evidence_signature TEXT, receipt_envelope TEXT,
      receipt_signature TEXT, sandbox_id TEXT, exec_id TEXT, run_id TEXT, intention_digest TEXT NOT NULL)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mission_reservations (
      mission_id TEXT PRIMARY KEY, authorization_id TEXT NOT NULL, run_id TEXT NOT NULL,
      sandbox_id TEXT NOT NULL, exec_id TEXT NOT NULL, plan_digest TEXT NOT NULL,
      config_digest TEXT NOT NULL, revision_sha TEXT NOT NULL, actions_json TEXT NOT NULL,
      descriptors_digest TEXT NOT NULL, next_idx INTEGER NOT NULL, blocked INTEGER NOT NULL,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, terminal TEXT NOT NULL DEFAULT 'active')`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, refresh_hash TEXT, identity TEXT NOT NULL,
      user_id TEXT NOT NULL, session_id TEXT NOT NULL, sandbox_id TEXT NOT NULL,
      exec_id TEXT NOT NULL, state TEXT NOT NULL, mission_id TEXT, authorization_id TEXT,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`);
    this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS session_refresh_unique ON sessions(refresh_hash)`);
    this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS session_provider_unique ON sessions(session_id)`);
    this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS session_fixture_unique ON sessions(mission_id, authorization_id, identity)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS failure_evidence (claim_key TEXT PRIMARY KEY, envelope TEXT NOT NULL, signature TEXT NOT NULL)`);
  }
  reserve(d) {
    const run = () => {
      const cur = this.sql.exec(
        `INSERT INTO mission_reservations (mission_id, authorization_id, run_id, sandbox_id, exec_id,
           plan_digest, config_digest, revision_sha, actions_json, descriptors_digest, next_idx, blocked, created_at, updated_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?) ON CONFLICT(mission_id) DO NOTHING RETURNING mission_id`,
        d.mission_id, d.authorization_id, d.run_id, d.sandbox_id, d.exec_id, d.plan_digest,
        d.config_digest, d.revision_sha, JSON.stringify(d.actions), d.descriptors_digest, d.agora, d.agora, d.exp);
      if ((cur.toArray ? cur.toArray() : []).length === 1) return { reserved: true };
      const sel = this.sql.exec("SELECT * FROM mission_reservations WHERE mission_id = ?", d.mission_id);
      const row = (sel.toArray ? sel.toArray() : [])[0];
      const same = row && row.authorization_id === d.authorization_id && row.run_id === d.run_id
        && row.sandbox_id === d.sandbox_id && row.exec_id === d.exec_id
        && row.plan_digest === d.plan_digest && row.config_digest === d.config_digest
        && row.revision_sha === d.revision_sha && row.actions_json === JSON.stringify(d.actions)
        && row.descriptors_digest === d.descriptors_digest;
      return { reserved: false, conflict: true, existing: Boolean(same) };
    };
    try { return this.ctx.storage.transactionSync ? this.ctx.storage.transactionSync(run) : { conflict: true }; }
    catch { return { reserved: false, conflict: true }; }
  }
  claim({ authorization_id, mission_id, run_id, sandbox_id, exec_id, sequence_index, action, jti, exp, agora, plan_digest, config_digest, revision_sha, intention_digest, session_binding }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const run = () => {
      const sel = this.sql.exec("SELECT * FROM mission_reservations WHERE mission_id = ?", mission_id);
      const res = (sel.toArray ? sel.toArray() : [])[0];
      if (!res || res.authorization_id !== authorization_id || res.run_id !== run_id
          || res.sandbox_id !== sandbox_id || res.exec_id !== exec_id
          || res.plan_digest !== plan_digest || res.config_digest !== config_digest
          || res.revision_sha !== revision_sha) return { claimed: false, conflict: true, reason: "reserva_divergente" };
      let actions; try { actions = JSON.parse(res.actions_json); } catch { return { claimed: false, conflict: true }; }
      const idx = actions.indexOf(action);
      const cleanup = action.endsWith("_CLEANUP_LOGOUT");
      if (idx < 0 || idx !== sequence_index) return { claimed: false, conflict: true, reason: "sequencia_divergente" };
      if (res.terminal !== "active" && res.terminal !== "reconciliation_required")
        return { claimed: false, conflict: true, reason: "missao_terminal" };
      if (agora >= res.expires_at || exp > res.expires_at || !/^[a-f0-9]{64}$/.test(intention_digest || ""))
        return { claimed: false, conflict: true, reason: "janela_divergente" };
      if (actions.some(a => this.stateOf({ authorization_id, mission_id, action: a })?.state === "consumed"))
        return { claimed: false, conflict: true, reason: "efeito_em_voo" };
      const refresh = action === "A_REFRESH_AFTER_LOCAL_LOGOUT";
      const logout = !refresh && action !== "A_ACCESS_AFTER_LOCAL_LOGOUT" && action.endsWith("_LOGOUT");
      if (!action.endsWith("_PASSWORD_LOGIN")) {
        const expected = refresh || action === "A_ACCESS_AFTER_LOCAL_LOGOUT" ? "closed" :
          action.endsWith("_AUTH_USER") ? "pending" : "open";
        const check = session_binding && this.sessionCheck(session_binding);
        if (!check?.ok || check.state !== expected || session_binding.identity !== action[0] ||
          session_binding.mission_id !== mission_id || session_binding.authorization_id !== authorization_id ||
          session_binding.run_id !== run_id || session_binding.sandbox_id !== sandbox_id || session_binding.exec_id !== exec_id ||
          session_binding.kind !== (refresh?"refresh":"token"))
          return { claimed:false, conflict:true, reason:"sessao_nao_elegivel" };
      }
      if (res.blocked && !cleanup) return { claimed: false, conflict: true, reason: "missao_bloqueada" };
      if (idx !== res.next_idx && !(cleanup && idx >= res.next_idx))
        return { claimed: false, conflict: true, reason: "fora_de_sequencia" };
      const auth = this.sql.exec(
        `INSERT INTO mission_authorizations (authorization_id, mission_id, plan_digest, config_digest, revision_sha, created_at)
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(authorization_id) DO NOTHING RETURNING authorization_id`,
        authorization_id, mission_id, plan_digest, config_digest, revision_sha, agora);
      if (!(auth.toArray ? auth.toArray() : []).length) {
        const cur0 = this.sql.exec(
          "SELECT mission_id, plan_digest, config_digest, revision_sha FROM mission_authorizations WHERE authorization_id = ?",
          authorization_id);
        const row = (cur0.toArray ? cur0.toArray() : [])[0];
        if (!row || row.mission_id !== mission_id || row.plan_digest !== plan_digest
            || row.config_digest !== config_digest || row.revision_sha !== revision_sha)
          return { claimed: false, conflict: true };
      }
      const cur = this.sql.exec(
        `INSERT INTO mission_claims (claim_key, authorization_id, mission_id, action, jti, state, exp, created_at, updated_at, sandbox_id, exec_id, run_id, intention_digest)
         VALUES (?, ?, ?, ?, ?, 'consumed', ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(claim_key) DO NOTHING RETURNING claim_key, state`,
        key, authorization_id, mission_id, action, jti, exp, agora, agora, sandbox_id, exec_id, run_id, intention_digest);
      const rows = cur.toArray ? cur.toArray() : [];
      if (rows.length !== 1) return { claimed: false };
      if (logout || refresh) {
        const col=refresh?"refresh_hash":"token_hash";
        const moved=this.sql.exec(`UPDATE sessions SET state=?,updated_at=? WHERE ${col}=? AND mission_id=? AND authorization_id=? AND state=? RETURNING token_hash`,
          logout?"logout_pending":"refresh_pending",agora,session_binding.hash,mission_id,authorization_id,logout?"open":"closed").toArray();
        if(moved.length!==1)throw Error("session transition conflict");
      }
      if (cleanup) this.sql.exec("UPDATE mission_reservations SET blocked = 1, updated_at = ? WHERE mission_id = ?", agora, mission_id);
      return { claimed: true, state: "consumed" };
    };
    try { return this.ctx.storage.transactionSync ? this.ctx.storage.transactionSync(run) : { conflict: true }; }
    catch { return { claimed: false, conflict: true }; }
  }
  // Reconciliation is evidence-only, never a new execution authorization.
  transition({ authorization_id, mission_id, action, from, to, agora, provider_correlation = null,
      evidence = null, evidence_signature = null, receipt_envelope = null, receipt_signature = null, sandbox_id = null, exec_id = null, eligible = false, session_resolution = null }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const run = () => {
    const reservation = this.sql.exec("SELECT * FROM mission_reservations WHERE mission_id = ?", mission_id).toArray()[0];
    if (!reservation || reservation.authorization_id !== authorization_id) return { updated: false };
    if(to==="completed"&&(!receipt_envelope||!receipt_signature))return {updated:false};
    const sessionAction = /^(A|B)_(PASSWORD_LOGIN|AUTH_USER|LOCAL_LOGOUT|CLEANUP_LOGOUT|REFRESH_AFTER_LOCAL_LOGOUT)$/.test(action);
    let resolvedRow = null;
    if (to === "reconciled") {
      const claim = this.stateOf({authorization_id,mission_id,action});
      if (!claim || !from.includes(claim.state)) return {updated:false};
      if (sessionAction) {
        const sr = session_resolution;
        const identity = action[0];
        const expectedUser = this.env?.[`CC524_USER_${identity}_ID`];
        if (!sr || !expectedUser || sr.identity !== identity || sr.user_id !== expectedUser ||
            sr.scope !== "all_sessions_related_to_fixture_run") return {updated:false};
        const found = this.sql.exec("SELECT * FROM sessions WHERE mission_id=? AND authorization_id=? AND identity=?",
          mission_id,authorization_id,identity).toArray()[0];
        if (found) {
          if (found.user_id !== sr.user_id || found.session_id !== sr.session_id ||
              !["pending","uncertain","logout_pending","refresh_pending","open","closed"].includes(found.state) ||
              sr.observed_state !== "all_related_sessions_closed") return {updated:false};
          resolvedRow = found;
        } else if (!action.endsWith("_PASSWORD_LOGIN") || sr.session_id !== null ||
                   !["session_not_created","all_related_sessions_closed"].includes(sr.observed_state)) {
          return {updated:false};
        }
        // Only repair a legacy completed-but-ineligible claim when blocked and
        // the corresponding unresolved session (or missing login row) exists.
        if (claim.state === "completed" && (!reservation.blocked ||
            !(action.endsWith("_AUTH_USER") && found?.state === "pending" ||
              action.endsWith("_PASSWORD_LOGIN") && !found))) return {updated:false};
      } else if (session_resolution || claim.state === "completed") return {updated:false};
    } else if (session_resolution) return {updated:false};
    const cur = this.sql.exec(
      `UPDATE mission_claims SET state = ?, updated_at = ?,
         provider_correlation = COALESCE(?, provider_correlation), evidence = COALESCE(?, evidence), evidence_signature = COALESCE(?, evidence_signature),
         receipt_envelope = COALESCE(?, receipt_envelope),
         receipt_signature = COALESCE(?, receipt_signature),
         sandbox_id = COALESCE(?, sandbox_id), exec_id = COALESCE(?, exec_id)
       WHERE claim_key = ? AND state IN (${from.map(() => "?").join(",")}) RETURNING claim_key, state`,
      to, agora, provider_correlation, evidence, evidence_signature, receipt_envelope, receipt_signature,
      sandbox_id, exec_id, key, ...from);
    const rows = cur.toArray ? cur.toArray() : [];
    if (rows.length === 1) {
      if (resolvedRow) {
        this.sql.exec("UPDATE sessions SET state='closed',updated_at=? WHERE mission_id=? AND authorization_id=? AND identity=? AND user_id=? AND session_id=?",
          agora,mission_id,authorization_id,resolvedRow.identity,resolvedRow.user_id,resolvedRow.session_id);
      }
      const actions = JSON.parse(reservation.actions_json), idx = actions.indexOf(action);
      const advance = to === "completed" && eligible && idx === reservation.next_idx && !reservation.blocked;
      const next = advance ? idx + 1 : reservation.next_idx;
      const blocked = reservation.blocked || to !== "completed" || !eligible;
      const sessions = this.sql.exec("SELECT * FROM sessions WHERE mission_id = ? AND authorization_id = ?", mission_id, authorization_id).toArray();
      const unsettled = sessions.some(s => s.state !== "closed") ||
        actions.some(a => {
          const claim = this.stateOf({authorization_id,mission_id,action:a});
          if (!claim) return false;
          if (["consumed","uncertain"].includes(claim.state)) return true;
          // No local row is NOT proof of no provider session. A login with
          // no row can be settled only by a conclusive signed reconciliation.
          if (a.endsWith("_PASSWORD_LOGIN") && !sessions.some(s=>s.identity===a[0])) {
            if (claim.state !== "reconciled" || !claim.evidence_signature) return true;
            try {
              const ev=JSON.parse(claim.evidence), sr=ev.session_resolution;
              return !sr || sr.identity!==a[0] || sr.scope!=="all_sessions_related_to_fixture_run" ||
                sr.session_id!==null || !["session_not_created","all_related_sessions_closed"].includes(sr.observed_state) ||
                ev.observed_state!==sr.observed_state;
            } catch { return true; }
          }
          return false;
        });
      const allNormal = actions.slice(next).every(a => a.endsWith("_CLEANUP_LOGOUT"));
      const terminal = blocked ? (unsettled ? "reconciliation_required" : "failed_closed") :
        allNormal && sessions.length === 2 && !unsettled ? "completed" : "active";
      this.sql.exec("UPDATE mission_reservations SET next_idx = ?, blocked = ?, updated_at = ?, terminal = ? WHERE mission_id = ?",
        next, blocked ? 1 : 0, agora, terminal, mission_id);
    }
    return { updated: rows.length === 1, state: rows[0]?.state ?? null };
    };
    if (!this.ctx.storage.transactionSync) return { updated: false };
    return this.ctx.storage.transactionSync(run);
  }
  sessionRegister(d) {
    const res=this.sql.exec("SELECT * FROM mission_reservations WHERE mission_id=?",d.mission_id).toArray()[0];
    const claim=this.stateOf({...d,action:d.identity+"_PASSWORD_LOGIN"});
    if(!res || res.authorization_id!==d.authorization_id || res.run_id!==d.run_id ||
       res.sandbox_id!==d.sandbox_id || res.exec_id!==d.exec_id || claim?.state!=="consumed" ||
       !["A","B"].includes(d.identity))return {registered:false};
    const cur = this.sql.exec(
      `INSERT INTO sessions (token_hash, refresh_hash, identity, user_id, session_id, sandbox_id, exec_id, state, mission_id, authorization_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?) ON CONFLICT(token_hash) DO NOTHING RETURNING token_hash`,
      d.token_hash, d.refresh_hash, d.identity, d.user_id, d.session_id, d.sandbox_id, d.exec_id,
      d.mission_id, d.authorization_id, d.agora, d.agora);
    return { registered: (cur.toArray ? cur.toArray() : []).length === 1 };
  }
  sessionCheck(d) {
    const col = d.kind === "refresh" ? "refresh_hash" : "token_hash";
    const cur = this.sql.exec(`SELECT * FROM sessions WHERE ${col} = ?`, d.hash);
    const row = (cur.toArray ? cur.toArray() : [])[0];
    const reservation = this.sql.exec("SELECT * FROM mission_reservations WHERE mission_id = ?", d.mission_id).toArray()[0];
    const ok = Boolean(row && reservation && reservation.run_id === d.run_id &&
      reservation.authorization_id === d.authorization_id &&
      row.mission_id === d.mission_id && row.authorization_id === d.authorization_id &&
      row.identity === d.identity && row.sandbox_id === d.sandbox_id &&
      row.exec_id === d.exec_id && row.user_id === d.user_id &&
      (d.kind === "refresh" || row.session_id === d.session_id));
    return { ok, state: ok ? row.state : null, session_id: ok ? row.session_id : null, user_id: ok ? row.user_id : null };
  }
  sessionTransition(d) {
    const binding = this.sessionCheck(d);
    const allowed = {pending:["open","uncertain"],open:["uncertain"],logout_pending:["closed","uncertain"],refresh_pending:["closed","uncertain"]};
    if (!binding.ok || !allowed[binding.state]?.includes(d.to)) return { updated: false };
    const col = d.kind === "refresh" ? "refresh_hash" : "token_hash";
    const row = this.sql.exec(`SELECT * FROM sessions WHERE ${col} = ?`, d.hash).toArray()[0];
    const cur = this.sql.exec(
      "UPDATE sessions SET state = ?, updated_at = ? WHERE token_hash = ? AND identity = ? AND state = ? RETURNING token_hash, state",
      d.to, d.agora, row.token_hash, d.identity, binding.state);
    const rows = cur.toArray ? cur.toArray() : [];
    return { updated: rows.length === 1, state: rows[0]?.state ?? null };
  }
  stateOf({ authorization_id, mission_id, action }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const cur = this.sql.exec(
      "SELECT state, provider_correlation, evidence, evidence_signature, receipt_envelope, receipt_signature, sandbox_id, exec_id, run_id, jti, intention_digest, exp, created_at, updated_at FROM mission_claims WHERE claim_key = ?", key);
    const rows = cur.toArray ? cur.toArray() : [];
    return rows[0] ?? null;
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST") return Response.json({ error: "rota_invalida" }, { status: 404 });
    let d; try { d = await request.json(); } catch { d = null; }
    if (!d || typeof d !== "object") return Response.json({ error: "dados_invalidos" }, { status: 400 });
    const agora = Number.isInteger(d.agora) ? d.agora : Math.floor(Date.now() / 1000);
    if (url.pathname === "/reserve") {
      const r = this.reserve({ ...d, agora });
      return Response.json(r, { status: r.reserved ? 200 : 409 });
    }
    if (url.pathname === "/session-register") {
      const r = this.sessionRegister({ ...d, agora });
      return Response.json(r, { status: r.registered ? 200 : 409 });
    }
    if (url.pathname === "/session-check") return Response.json(this.sessionCheck(d));
    if (url.pathname === "/session-transition") {
      const r = this.sessionTransition({ ...d, agora });
      return Response.json(r, { status: r.updated ? 200 : 409 });
    }
    if (typeof d.authorization_id !== "string" || typeof d.mission_id !== "string"
        || typeof d.action !== "string")
      return Response.json({ error: "dados_invalidos" }, { status: 400 });
    if (url.pathname === "/claim") {
      if (typeof d.jti !== "string" || !d.jti || !Number.isInteger(d.exp))
        return Response.json({ error: "dados_invalidos" }, { status: 400 });
      const r = this.claim({ ...d, agora });
      return Response.json(r, { status: r.claimed ? 200 : 409 });
    }
    if (url.pathname === "/transition") {
      const allowed = { completed: ["consumed"], uncertain: ["consumed"] };
      if (!allowed[d.to]) return Response.json({ error: "transicao_invalida" }, { status: 400 });
      const r = this.transition({ ...d, from: allowed[d.to], agora,
        evidence: typeof d.evidence === "string" && d.evidence.length <= 8192 ? d.evidence : null,
        evidence_signature: typeof d.evidence_signature === "string" ? d.evidence_signature : null,
        receipt_envelope: typeof d.receipt_envelope === "string" && d.receipt_envelope.length <= 16384 ? d.receipt_envelope : null,
        receipt_signature: typeof d.receipt_signature === "string" ? d.receipt_signature : null,
        sandbox_id: typeof d.sandbox_id === "string" ? d.sandbox_id : null,
        exec_id: typeof d.exec_id === "string" ? d.exec_id : null });
      return Response.json(r, { status: r.updated ? 200 : 409 });
    }
    if (url.pathname === "/reconcile") {
      const ev = d.evidence_signed;
      const cur0 = this.stateOf(d);
      const sessionAction = /^(A|B)_(PASSWORD_LOGIN|AUTH_USER|LOCAL_LOGOUT|CLEANUP_LOGOUT|REFRESH_AFTER_LOCAL_LOGOUT)$/.test(d.action);
      if (!ev || typeof ev.provider_correlation !== "string" || !ev.provider_correlation.trim() ||
          ev.provider_correlation.length > 512 ||
          !Number.isInteger(ev.effect_at) || !Number.isInteger(ev.observed_at) ||
          ev.observed_at < ev.effect_at || ev.observed_at > agora + 30 || agora - ev.observed_at > 86400 ||
          (sessionAction ? (!ev.session_resolution || ev.observed_state !== ev.session_resolution.observed_state ||
            !["session_not_created","all_related_sessions_closed"].includes(ev.observed_state)) :
            (ev.session_resolution != null || !["no_effect_observed","effect_observed"].includes(ev.observed_state)))
          || ev.authorization_id !== d.authorization_id || ev.mission_id !== d.mission_id
          || ev.action !== d.action || typeof ev.run_id !== "string"
          || typeof ev.sandbox_id !== "string" || typeof ev.exec_id !== "string"
          || !cur0 || cur0.run_id !== ev.run_id || cur0.sandbox_id !== ev.sandbox_id
          || cur0.exec_id !== ev.exec_id || cur0.jti !== ev.jti || cur0.intention_digest !== ev.intention_digest
          || ev.effect_at < cur0.created_at - 30 || ev.effect_at > cur0.exp + 30
          || ev.observed_at < cur0.updated_at
          || (cur0.state === "consumed" && (agora <= cur0.exp + 30 || ev.observed_at <= cur0.exp + 30))
          || JSON.stringify(ev).length > 8192
          || typeof d.evidence_signature !== "string"
          || !this.env?.RECONCILE_PUBLIC_KEY_JWK
          || !(await verifyEd25519(this.env.RECONCILE_PUBLIC_KEY_JWK, ev, d.evidence_signature)))
        return Response.json({ error: "evidencia_reconciliacao_invalida" }, { status: 400 });
      const r = this.transition({ ...d, from: ["uncertain", "consumed", "completed"], to: "reconciled", agora,
        provider_correlation: ev.provider_correlation,
        evidence: JSON.stringify(ev), evidence_signature: d.evidence_signature,
        session_resolution: ev.session_resolution ?? null });
      return Response.json(r, { status: r.updated ? 200 : 409 });
    }
    if (url.pathname === "/failure") {
      const s = this.stateOf(d);
      if (!s || !d.envelope || !d.signature) return Response.json({ stored:false },{status:400});
      const key = `${d.authorization_id}\n${d.mission_id}\n${d.action}`;
      const rows = this.sql.exec("INSERT INTO failure_evidence (claim_key,envelope,signature) VALUES (?,?,?) ON CONFLICT(claim_key) DO NOTHING RETURNING claim_key",key,d.envelope,d.signature).toArray();
      return Response.json({stored:rows.length===1},{status:rows.length===1?200:409});
    }
    if (url.pathname === "/state") {
      const s = this.stateOf(d);
      const key = `${d.authorization_id}\n${d.mission_id}\n${d.action}`;
      const failure = this.sql.exec("SELECT envelope, signature FROM failure_evidence WHERE claim_key = ?", key).toArray()[0] ?? null;
      return Response.json(s ? {...s, failure} : { state: null }, { status: s ? 200 : 404 });
    }
    return Response.json({ error: "rota_invalida" }, { status: 404 });
  }
}

async function doCall(env, path, payload) {
  if (!env?.ANTI_REPLAY) return null;
  try {
    const stub = env.ANTI_REPLAY.get(env.ANTI_REPLAY.idFromName(DO_NOME));
    const remaining=Math.min(3000,(env.__cc524_deadline??(Date.now()+3000))-Date.now());
    if(remaining<=0)return null;
    return await stub.fetch(`https://anti-replay.internal${path}`, {
      method:"POST",headers:{"content-type":"application/json"},signal:AbortSignal.timeout(remaining),
      body:JSON.stringify(payload)});
  } catch { return null; }
}

export function rotaPermitida(metodo, url) {
  if (EXATAS.has(`${metodo} ${url.pathname}${url.search}`)) return true;
  if (metodo !== "HEAD" || !(url.pathname in FILTROS)) return false;
  const chaves = [...url.searchParams.keys()];
  if (new Set(chaves).size !== chaves.length || !chaves.includes("select")) return false;
  for (const [k, v] of url.searchParams) {
    if (!FILTROS[url.pathname].has(k)) return false;
    if (k === "select" && !SELECT_OK[url.pathname].has(v)) return false;
    if (k === "status" && v !== "eq.active") return false;
    if (k !== "select" && !/^eq\.[A-Za-z0-9._-]{1,128}$/.test(v)) return false;
  }
  return true;
}

function jwtClaims(headers) {
  const auth = headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return null;
  try { return parseB64urlJson(token.split(".")[1]); } catch { return null; }
}
const HEADERS_APP = new Set(["apikey","authorization","content-type","prefer",
  "x-agencia-intention","x-agencia-signature","x-agencia-caller","x-agencia-caller-signature"]);
// Metadados de transporte/provedor (Cloudflare/HTTP client): descartados
// explicitamente, nunca encaminhados nem tratados como header de aplicacao.
const HEADERS_TRANSPORTE = new Set(["accept","accept-encoding","accept-language","connection",
  "host","content-length","user-agent","priority","x-forwarded-for","x-forwarded-proto",
  "x-forwarded-host","x-real-ip","true-client-ip","cf-connecting-ip","cf-ipcountry","cf-ray",
  "cf-visitor","cf-worker","cf-ew-via","cdn-loop","x-request-id","traceparent","tracestate"]);
const ehTransporte = (k) => HEADERS_TRANSPORTE.has(k) || k.startsWith("cf-") || k.startsWith("sec-");

export async function validarIntencao(request, env, corpoTexto, agoraS = Math.floor(Date.now() / 1000)) {
  if (!env?.INTENTION_PUBLIC_KEY_JWK) return { ok: false, erro: "gateway_sem_chave_publica_intencao", status: 503 };
  if (!env?.RECEIPT_SIGNING_KEY_JWK) return { ok: false, erro: "gateway_sem_autoridade_recibo", status: 503 };
  if (!env?.ANTI_REPLAY) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  if (!env?.CC524_REVISION_SHA) return { ok: false, erro: "gateway_sem_revisao_fixada", status: 503 };
  if (!env?.CC524_TRUSTED_CONFIG_DIGEST) return { ok: false, erro: "gateway_sem_config_confiavel", status: 503 };
  if (!env?.CALLER_PUBLIC_KEY_JWK || !env?.CC524_CALLER_ID) return { ok: false, erro: "gateway_sem_autoridade_invocacao", status: 503 };
  if (!env?.CC524_USER_A_ID || !env?.CC524_USER_B_ID) return { ok: false, erro: "gateway_sem_binding_fixture", status: 503 };
  if (!env?.CC524_PUBLISHABLE_KEY) return { ok: false, erro: "gateway_sem_publishable_key", status: 503 };
  if (!env?.CC524_SANDBOX_ID || !env?.CC524_EXEC_ID) return { ok: false, erro: "gateway_sem_sandbox_exec", status: 503 };
  for (const [k, val] of request.headers) {
    const nome = k.toLowerCase();
    if (ehTransporte(nome)) continue; // descartado, nao encaminhado
    if (!HEADERS_APP.has(nome)) return { ok: false, erro: "header_nao_permitido", status: 401 };
    if (/[\r\n]/.test(val) || val.length > 8192) return { ok: false, erro: "header_valor_invalido", status: 401 };
  }
  const ct = request.headers.get("content-type");
  if (ct && ct.split(";")[0].trim() !== "application/json")
    return { ok: false, erro: "content_type_invalido", status: 401 };
  const prefer = request.headers.get("prefer");
  if (prefer && (request.method !== "HEAD" || prefer !== "count=exact"))
    return { ok: false, erro: "prefer_invalido", status: 401 };
  const authH = request.headers.get("authorization");
  if (authH && !/^Bearer [A-Za-z0-9._-]{1,4096}$/.test(authH))
    return { ok: false, erro: "authorization_invalido", status: 401 };
  if (request.headers.get("apikey") !== env.CC524_PUBLISHABLE_KEY)
    return { ok: false, erro: "apikey_divergente", status: 401 };
  const bruto = request.headers.get("x-agencia-intention");
  const assinatura = request.headers.get("x-agencia-signature");
  if (!bruto || !assinatura) return { ok: false, erro: "intencao_ausente", status: 401 };
  let intencao;
  try { intencao = parseB64urlJson(bruto); }
  catch { return { ok: false, erro: "intencao_malformada", status: 401 }; }
  const schemaErro = validateIntentionSchema(intencao, agoraS);
  if (schemaErro) return { ok: false, erro: schemaErro, status: 401 };
  if (!(await verifyEd25519(env.INTENTION_PUBLIC_KEY_JWK, intencao, assinatura)))
    return { ok: false, erro: "assinatura_intencao_invalida", status: 401 };
  const url = new URL(request.url);
  if (intencao.method !== request.method || intencao.path !== url.pathname + url.search)
    return { ok: false, erro: "intencao_divergente", status: 401 };
  if (intencao.revision_sha !== env.CC524_REVISION_SHA)
    return { ok: false, erro: "revisao_divergente", status: 401 };
  if (intencao.config_digest !== env.CC524_TRUSTED_CONFIG_DIGEST)
    return { ok: false, erro: "config_divergente", status: 401 };
  if (intencao.sandbox_id !== env.CC524_SANDBOX_ID || intencao.exec_id !== env.CC524_EXEC_ID)
    return { ok: false, erro: "sandbox_exec_divergente", status: 401 };
  // Caller custodiante autenticado, autoridade de invocacao fixa.
  if (request.headers.get("x-agencia-caller") !== env.CC524_CALLER_ID)
    return { ok: false, erro: "caller_divergente", status: 401 };
  const callerPayload = { caller_id: env.CC524_CALLER_ID, authorization_id: intencao.authorization_id,
    mission_id: intencao.mission_id, run_id: intencao.run_id, sandbox_id: intencao.sandbox_id,
    exec_id: intencao.exec_id, sequence_index: intencao.sequence_index,
    action: intencao.action, jti: intencao.jti };
  if (!(await verifyEd25519(env.CALLER_PUBLIC_KEY_JWK, callerPayload,
      request.headers.get("x-agencia-caller-signature") || "")))
    return { ok: false, erro: "caller_assinatura_invalida", status: 401 };
  const digest = await requestDigest({ method: request.method, path: intencao.path,
    identity: intencao.identity, action: intencao.action, bodyText: corpoTexto });
  if (digest !== intencao.request_digest) return { ok: false, erro: "digest_divergente", status: 401 };
  // Vinculo identidade<->fixture quando derivavel sem segredo.
  const esperadoId = env[`CC524_USER_${intencao.identity}_ID`];
  const claims = jwtClaims(request.headers);
  const ehLogin = intencao.path.startsWith("/auth/v1/token?grant_type=password");
  const ehRefresh = intencao.path.startsWith("/auth/v1/token?grant_type=refresh_token");
  if (!ehLogin && !ehRefresh) {
    // Sessao obrigatoria e vinculada a fixture/identidade da intencao.
    if (!claims?.sub || claims.sub !== esperadoId || !claims.session_id
        || claims.role !== "authenticated" || claims.iss !== `https://${HOST}/auth/v1`)
      return { ok: false, erro: "sessao_fixture_divergente", status: 401 };
  } else if (claims?.sub && claims.sub !== esperadoId) {
    return { ok: false, erro: "identidade_fixture_divergente", status: 401 };
  }
  const userParam = url.searchParams.get("user_id");
  if (userParam && esperadoId && userParam !== `eq.${esperadoId}`)
    return { ok: false, erro: "identidade_fixture_divergente", status: 401 };
  if (corpoTexto) {
    try { const b = JSON.parse(corpoTexto);
      if (b.email && b.email !== `cc524-session-fixture-${intencao.identity.toLowerCase()}@hml.invalid`)
        return { ok: false, erro: "identidade_fixture_divergente", status: 401 };
    } catch { return { ok: false, erro: "corpo_malformado", status: 400 }; }
  }
  // Vinculo de sessao observado pelo provedor no dominio custodiante:
  // decode de JWT nao e autenticacao; token/refresh devem casar com o hash
  // registrado na emissao (login) para esta identidade/sandbox/exec.
  let sessionBinding = null;
  if (!ehLogin) {
    let kind = "token", segredo = (request.headers.get("authorization") || "").replace(/^Bearer /, "");
    if (ehRefresh) {
      kind = "refresh";
      try { segredo = JSON.parse(corpoTexto).refresh_token || ""; } catch { segredo = ""; }
    }
    if (!segredo) return { ok: false, erro: "sessao_ausente", status: 401 };
    sessionBinding = {kind, hash: await sha256Hex(segredo), identity: intencao.identity,
      sandbox_id: intencao.sandbox_id, exec_id: intencao.exec_id, mission_id: intencao.mission_id,
      authorization_id: intencao.authorization_id, run_id: intencao.run_id,
      user_id: esperadoId, session_id: ehRefresh ? null : claims?.session_id ?? null};
    const chkResp = await doCall(env, "/session-check", sessionBinding);
    let chk = null; try { chk = chkResp ? await chkResp.json() : null; } catch {}
    if (!chk?.ok) return { ok: false, erro: "sessao_nao_vinculada", status: 401 };
    const logout = intencao.path.startsWith("/auth/v1/logout");
    const expectedState = ehRefresh || intencao.action === "A_ACCESS_AFTER_LOCAL_LOGOUT" ? "closed" :
      intencao.action.endsWith("_AUTH_USER") ? "pending" : "open";
    if (chk.state !== expectedState) return { ok: false, erro: "sessao_estado_divergente", status: 401 };
    // Residual JWT apos logout local e legitimo: token vinculado closed passa
    // em HEAD/GET; refresh vinculado closed e a negativa esperada do canonico.
  }
  // Uso unico duravel por autorizacao+missao+acao, consumido ANTES do upstream.
  const claim = await doCall(env, "/claim", { authorization_id: intencao.authorization_id,
    mission_id: intencao.mission_id, run_id: intencao.run_id, sandbox_id: intencao.sandbox_id,
    exec_id: intencao.exec_id, sequence_index: intencao.sequence_index,
    action: intencao.action, jti: intencao.jti,
    exp: intencao.exp, agora: agoraS, intention_digest: await sha256Hex(canonicalJson(intencao)), session_binding: sessionBinding, plan_digest: intencao.plan_digest,
    config_digest: intencao.config_digest, revision_sha: intencao.revision_sha });
  if (!claim) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  if (claim.status === 409) return { ok: false, erro: "missao_ja_consumida", status: 409 };
  if (claim.status !== 200) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  return { ok: true, intencao, sessionBinding };
}

async function emitirRecibo(env, intencao, { method, path, status, count, classification, corpoBuf }) {
  const recibo = { v: 1, authorization_id: intencao.authorization_id, mission_id: intencao.mission_id,
    action: intencao.action, identity: intencao.identity, jti: intencao.jti, run_id: intencao.run_id,
    intention_digest: await sha256Hex(canonicalJson(intencao)),
    config_digest: intencao.config_digest, plan_digest: intencao.plan_digest,
    revision_sha: intencao.revision_sha, method, path, status, count, classification,
    body_sha256: await sha256Hex(corpoBuf),
    sandbox_id: intencao.sandbox_id, exec_id: intencao.exec_id, ts: new Date().toISOString() };
  const bruto = b64urlJson(recibo);
  return { bruto, assinatura: await signEd25519(env.RECEIPT_SIGNING_KEY_JWK, recibo) };
}

export async function handle(request, env = {}, fetchImpl = fetch) {
  env={...env,__cc524_deadline:Date.now()+14000};
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/__agencia_health") {
    return Response.json({ status: "ok", mode: "gateway-custodiante-candidato", host: HOST,
      gateway: GATEWAY_URL, intention_authority_configured: Boolean(env.INTENTION_PUBLIC_KEY_JWK),
      receipt_authority_configured: Boolean(env.RECEIPT_SIGNING_KEY_JWK),
      anti_replay_configured: Boolean(env.ANTI_REPLAY),
      revision_pinned: Boolean(env.CC524_REVISION_SHA), authenticated_test: false });
  }
  if (request.method === "POST" && url.pathname === "/__agencia_reserve") {
    // Reserva exclusiva atomica da missao/autorizacao/run/sandbox/exec antes
    // do primeiro efeito: payload assinado pela autoridade de intencao e
    // despacho assinado pelo caller custodiante fixo.
    if (!env.INTENTION_PUBLIC_KEY_JWK || !env.CALLER_PUBLIC_KEY_JWK || !env.CC524_CALLER_ID
        || !env.ANTI_REPLAY || !env.CC524_REVISION_SHA || !env.CC524_TRUSTED_CONFIG_DIGEST
        || !env.CC524_SANDBOX_ID || !env.CC524_EXEC_ID)
      return Response.json({ error: "gateway_nao_configurado" }, { status: 503 });
    for (const [k] of request.headers) {
      const nome = k.toLowerCase();
      if (ehTransporte(nome)) continue;
      if (!["content-type","x-agencia-caller","x-agencia-caller-signature"].includes(nome))
        return Response.json({ error: "header_nao_permitido" }, { status: 401 });
    }
    let corpo; try { corpo = await request.json(); } catch { corpo = null; }
    const res = corpo?.reservation;
    if (!res || validateReservationSchema(res)
        || res.revision_sha !== env.CC524_REVISION_SHA
        || res.config_digest !== env.CC524_TRUSTED_CONFIG_DIGEST
        || res.sandbox_id !== env.CC524_SANDBOX_ID || res.exec_id !== env.CC524_EXEC_ID
        || request.headers.get("x-agencia-caller") !== env.CC524_CALLER_ID
        || !(await verifyEd25519(env.INTENTION_PUBLIC_KEY_JWK, res, corpo.signature || ""))
        || !(await verifyEd25519(env.CALLER_PUBLIC_KEY_JWK,
            { caller_id: env.CC524_CALLER_ID, reservation_digest: await sha256Hex(canonicalJson(res)) },
            request.headers.get("x-agencia-caller-signature") || "")))
      return Response.json({ error: "reserva_invalida" }, { status: 401 });
    const r = await doCall(env, "/reserve", { ...res, agora: Math.floor(Date.now() / 1000) });
    if (!r) return Response.json({ error: "anti_replay_indisponivel" }, { status: 503 });
    const dados = await r.json().catch(() => ({}));
    return Response.json(dados, { status: r.status });
  }
  if (request.method === "POST" && ["/__agencia_evidence","/__agencia_reconcile"].includes(url.pathname)) {
    // Independent read/reconciliation authority; never export token/session rows.
    let q; try { q = await request.json(); } catch { q = null; }
    const p=q?.payload, now=Math.floor(Date.now()/1000);
    if (!p || p.aud !== GATEWAY_URL || p.operation !== url.pathname || !Number.isInteger(p.iat) ||
        !Number.isInteger(p.exp) || p.iat > now+30 || p.exp <= now || p.exp-p.iat > 120 ||
        !env.RECONCILE_PUBLIC_KEY_JWK || !await verifyEd25519(env.RECONCILE_PUBLIC_KEY_JWK,p,q.signature||""))
      return Response.json({error:"evidence_authority_denied"},{status:401});
    const binding={authorization_id:p.authorization_id,mission_id:p.mission_id,action:p.action};
    const read=await doCall(env,"/state",binding);
    const s=read?.status===200 ? await read.json() : null;
    if (!s || s.run_id!==p.run_id || s.sandbox_id!==p.sandbox_id || s.exec_id!==p.exec_id ||
        s.jti!==p.jti || s.intention_digest!==p.intention_digest)
      return Response.json({error:"evidence_binding_denied"},{status:404});
    if (url.pathname==="/__agencia_evidence") return Response.json(s,{headers:{"cache-control":"no-store"}});
    const rec=await doCall(env,"/reconcile",{...binding,evidence_signed:p.evidence,evidence_signature:p.evidence_signature});
    return Response.json(rec ? await rec.json() : {error:"unavailable"},{status:rec?.status??503});
  }
  if (!rotaPermitida(request.method, url))
    return Response.json({ error: "contrato_violado" }, { status: 403 });
  const corpoBuf = ["GET", "HEAD"].includes(request.method)
    ? new ArrayBuffer(0) : await request.arrayBuffer();
  const corpoTexto = new TextDecoder().decode(corpoBuf);
  const v = await validarIntencao(request, env, corpoTexto);
  if (!v.ok) return Response.json({ error: v.erro }, { status: v.status ?? 401 });
  const intencao = v.intencao;
  // Upstream construido explicitamente: somente campos de aplicacao aprovados.
  const headers = new Headers();
  headers.set("apikey", env.CC524_PUBLISHABLE_KEY);
  if (request.headers.get("authorization")) headers.set("authorization", request.headers.get("authorization"));
  if (!["GET", "HEAD"].includes(request.method) && corpoBuf.byteLength) headers.set("content-type", "application/json");
  if (request.method === "HEAD") headers.set("prefer", "count=exact");
  const agora = Math.floor(Date.now() / 1000);
  // Finalizacao duravel: transicao + envelope assinado persistidos no DO e
  // CONFIRMADOS antes de qualquer sucesso. Falha => uncertain persistido ou
  // erro com envelope no corpo (evidencia preservada), nunca sucesso.
  const lerEstado = async () => {
    const r = await doCall(env, "/state", { authorization_id: intencao.authorization_id,
      mission_id: intencao.mission_id, action: intencao.action });
    if (!r || r.status !== 200) return null;
    try { return await r.json(); } catch { return null; }
  };
  const finalizar = async ({ to, evidence, status, count, classification, corpoBuf, eligible = false }) => {
    // HEAD: recibo assina bytes vazios tambem em falha (corpo nao observavel).
    const corpoRecibo = request.method === "HEAD" ? new ArrayBuffer(0) : corpoBuf;
    let rec;
    try { rec = await emitirRecibo(env, intencao, { method: request.method,
      path: url.pathname + url.search, status, count, classification, corpoBuf: corpoRecibo }); }
    catch { rec = null; }
    if (rec) {
      const r = await doCall(env, "/transition", { authorization_id: intencao.authorization_id,
        mission_id: intencao.mission_id, action: intencao.action, to, agora, evidence, eligible,
        receipt_envelope: rec.bruto, receipt_signature: rec.assinatura,
        sandbox_id: intencao.sandbox_id, exec_id: intencao.exec_id });
      let ok = false;
      try { ok = r?.status === 200 && (await r.clone().json()).updated === true; } catch {}
      if (ok) return { ok: true, rec, persisted: true };
      // Resposta do DO perdida apos commit: ler estado/envelope por canal
      // confiavel e distinguir commit confirmado de indeterminado.
      const estado = await lerEstado();
      if (estado && estado.state === to && estado.receipt_envelope === rec.bruto
          && estado.receipt_signature === rec.assinatura)
        return { ok: true, rec, persisted: true, readback: true };
      if (estado && ["completed", "uncertain", "reconciled"].includes(estado.state)
          && estado.receipt_envelope && estado.receipt_signature)
        return { ok: false, persisted: true, commit_indeterminado: true,
          rec: { bruto: estado.receipt_envelope, assinatura: estado.receipt_signature }, attempted:rec,
          erroBody: new TextEncoder().encode(JSON.stringify({ error: "commit_indeterminado", state: estado.state })) };
      if (!estado)
        return { ok: false, persisted: false, commit_indeterminado: true, rec,
          erroBody: new TextEncoder().encode(JSON.stringify({ error: "persistencia_nao_confirmada" })) };
    }
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    let recU = null;
    try { recU = await emitirRecibo(env, intencao, { method: request.method,
      path: url.pathname + url.search, status, count: null,
      classification: "EFFECT_UNCERTAIN", corpoBuf: request.method === "HEAD" ? new ArrayBuffer(0) : erroBody }); } catch {}
    if (recU) {
      const r2 = await doCall(env, "/transition", { authorization_id: intencao.authorization_id,
        mission_id: intencao.mission_id, action: intencao.action, to: "uncertain", agora,
        evidence: "TRANSITION_OR_RECEIPT_UNCONFIRMED", receipt_envelope: recU.bruto,
        receipt_signature: recU.assinatura, sandbox_id: intencao.sandbox_id,
        exec_id: intencao.exec_id });
      let ok2 = false;
      try { ok2 = r2?.status === 200 && (await r2.clone().json()).updated === true; } catch {}
      if (!ok2) {
        const estado = await lerEstado();
        if (estado?.state === "uncertain" && estado.receipt_envelope === recU.bruto) ok2 = true;
        else if (estado?.receipt_envelope && estado?.receipt_signature)
          return { ok: false, persisted: true, commit_indeterminado: true,
            rec: { bruto: estado.receipt_envelope, assinatura: estado.receipt_signature }, erroBody };
      }
      // Nunca alegar uncertain persistido sem confirmacao/readback do DO.
      return { ok: false, rec: recU, attempted:rec, persisted: ok2, erroBody };
    }
    return { ok: false, rec: null, persisted: false, erroBody };
  };
  const respostaIncerta = async (fin) => {
    const body = request.method === "HEAD" ? null : fin.erroBody;
    const rec = await emitirRecibo(env,intencao,{method:request.method,path:url.pathname+url.search,status:502,count:null,
      classification:"EFFECT_UNCERTAIN",corpoBuf:body??new ArrayBuffer(0)}).catch(()=>null);
    const proof={v:1,intention_digest:await sha256Hex(canonicalJson(intencao)),
      persistence:fin.persisted&&!fin.commit_indeterminado?"confirmed":"indeterminate",
      original_envelope:(fin.attempted??fin.rec)?.bruto??null,original_signature:(fin.attempted??fin.rec)?.assinatura??null,
      stored_envelope:fin.rec?.bruto??null,stored_signature:fin.rec?.assinatura??null,
      error_envelope:rec?.bruto??null,error_signature:rec?.assinatura??null};
    const envelope=b64urlJson(proof), signature=await signEd25519(env.RECEIPT_SIGNING_KEY_JWK,proof).catch(()=>null);
    if(signature) await doCall(env,"/failure",{authorization_id:intencao.authorization_id,
      mission_id:intencao.mission_id,action:intencao.action,envelope,signature});
    return new Response(body,{status:502,headers:{"content-type":"application/json","cache-control":"no-store",
      "x-agencia-persistence":proof.persistence==="confirmed"?"confirmed":"unconfirmed",
      ...(rec?{"x-agencia-receipt":rec.bruto,"x-agencia-receipt-signature":rec.assinatura}:{}),
      ...(signature?{"x-agencia-failure":envelope,"x-agencia-failure-signature":signature}:{})}});
  };
  let resp;
  try {
    resp = await fetchImpl(`https://${HOST}${url.pathname}${url.search}`, {
      method: request.method, headers,
      body: ["GET", "HEAD"].includes(request.method) ? undefined : corpoBuf,
      redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(Math.max(1,Math.min(8000,env.__cc524_deadline-Date.now()))) });
  } catch {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    const fin = await finalizar({ to: "uncertain", evidence: "UPSTREAM_NETWORK_ERROR",
      status: 0, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return respostaIncerta(fin.ok ? {...fin,erroBody} : fin);
  }
  if (resp.status >= 300 && resp.status < 400) {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "redirect_recusado" }));
    const fin = await finalizar({ to: "uncertain", evidence: "UPSTREAM_REDIRECT_REFUSED",
      status: resp.status, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return respostaIncerta(fin.ok ? {...fin,erroBody} : fin);
  }
  let corpoSaida;
  try { corpoSaida = request.method === "HEAD" ? null : await resp.arrayBuffer(); }
  catch {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    const fin = await finalizar({ to: "uncertain", evidence: "UPSTREAM_BODY_READ_FAILED",
      status: resp.status, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return respostaIncerta(fin.ok ? { ...fin, erroBody } : fin);
  }
  // Vinculo de sessao no dominio custodiante (hashes apenas, sem segredo em
  // recibo/log): login registra tokens observados do provedor; logout fecha;
  // refresh aceito inesperadamente marca uncertain. Falha => efeito incerto.
  const ehLoginResp = url.pathname === "/auth/v1/token" && url.search.includes("grant_type=password");
  const ehRefreshResp = url.pathname === "/auth/v1/token" && url.search.includes("grant_type=refresh_token");
  const ehLogoutResp = url.pathname === "/auth/v1/logout";
  const bearer = (request.headers.get("authorization") || "").replace(/^Bearer /, "");
  let sessaoOk = true;
  let json = null; try { if (corpoSaida) json = JSON.parse(new TextDecoder().decode(corpoSaida)); } catch {}
  const moveSession = async(to) => v.sessionBinding && (await doCall(env,"/session-transition",{...v.sessionBinding,to,agora}))?.status===200;
  if (ehLoginResp && resp.status === 200) {
    try {
      const data = JSON.parse(new TextDecoder().decode(corpoSaida));
      const claims = parseB64urlJson((data.access_token || "").split(".")[1]);
      const esperadoId = env[`CC524_USER_${intencao.identity}_ID`];
      if (claims.sub !== esperadoId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(claims.session_id||"") || claims.role !== "authenticated"
          || claims.iss !== `https://${HOST}/auth/v1` || !Number.isInteger(claims.iat) || claims.iat < agora-30 || claims.iat > agora+30 || !Number.isInteger(claims.exp) || claims.exp <= agora || data.user?.id !== claims.sub
          || data.user?.email !== `cc524-session-fixture-${intencao.identity.toLowerCase()}@hml.invalid`
          || typeof data.refresh_token !== "string" || !data.refresh_token) sessaoOk = false;
      else {
        const reg = await doCall(env, "/session-register", {
          token_hash: await sha256Hex(data.access_token),
          refresh_hash: await sha256Hex(data.refresh_token), identity: intencao.identity,
          user_id: claims.sub, session_id: claims.session_id,
          sandbox_id: intencao.sandbox_id, exec_id: intencao.exec_id,
          mission_id: intencao.mission_id, authorization_id: intencao.authorization_id, run_id:intencao.run_id,
          agora });
        sessaoOk = reg?.status === 200;
      }
    } catch { sessaoOk = false; }
  } else if (ehLoginResp) {
    // A non-success response alone is not provider proof of non-creation.
    sessaoOk = false;
  } else if (intencao.action.endsWith("_AUTH_USER")) {
    sessaoOk = resp.status === 200 && json?.id === v.sessionBinding?.user_id &&
      json?.email === `cc524-session-fixture-${intencao.identity.toLowerCase()}@hml.invalid` && await moveSession("open");
    // Keep unverified session pending; the independent signed reconciliation
    // can settle it. Do not execute a logout using an unverified identity.
  } else if (ehLogoutResp) {
    sessaoOk = resp.status === 204 && await moveSession("closed");
    if (!sessaoOk) await moveSession("uncertain");
  } else if (ehRefreshResp) {
    // Refresh has no bearer; positive or unclassified response is uncertain.
    if(eligibleOutcome(intencao.action,resp.status,null,json))sessaoOk=await moveSession("closed");
    else {await moveSession("uncertain");sessaoOk=false;}
  }
  if (!sessaoOk) {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    const observed=await emitirRecibo(env,intencao,{method:request.method,path:url.pathname+url.search,status:resp.status,count:null,classification:"EFFECT_UNCERTAIN",corpoBuf:corpoSaida??new ArrayBuffer(0)}).catch(()=>null);
    const finS = await finalizar({ to: "uncertain", evidence: "SESSION_BINDING_UNCONFIRMED",
      status: resp.status, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return respostaIncerta({...finS,erroBody:finS.erroBody??erroBody,attempted:observed??finS.attempted});
  }
  const cr = /^(?:\d+-\d+|\*)\/(\d+)$/.exec(resp.headers.get("content-range") || "");
  const count = cr ? Number(cr[1]) : null;
  const incerto = resp.status >= 500;
  const fin = await finalizar({ to: incerto ? "uncertain" : "completed",
    evidence: `HTTP_${resp.status}`, status: resp.status, count,
    eligible: !incerto && eligibleOutcome(intencao.action,resp.status,count,json),
    classification: incerto ? "EFFECT_UNCERTAIN" : (resp.status >= 400 ? "HTTP_NEGATIVE_OBSERVED" : "HTTP_OBSERVED"),
    corpoBuf: corpoSaida ?? new ArrayBuffer(0) });
  if (!fin.ok) return respostaIncerta(fin);
  const saida = new Headers(resp.headers);
  saida.delete("location"); saida.delete("set-cookie");
  saida.set("x-agencia-receipt", fin.rec.bruto);
  saida.set("x-agencia-receipt-signature", fin.rec.assinatura);
  return new Response([204, 304].includes(resp.status) ? null : corpoSaida, { status: resp.status, headers: saida });
}

export default { fetch: (request, env) => handle(request, env) };
