// Gateway custodiante candidato #524 (NAO publicado). Correcao 7593335569 item 3:
// intencao Ed25519 de autoridade externa separada (so chave publica aqui),
// uso unico duravel por autorizacao+missao+acao no DO SQLite, recibo obrigatorio
// assinado por autoridade de recibo distinta (chave privada so neste dominio),
// corpo Auth nunca entra em recibo/log. Sem chave/binding: fail-closed antes do upstream.
import { GATEWAY_URL, b64urlJson, canonicalJson, parseB64urlJson, requestDigest, sha256Hex,
  signEd25519, validateIntentionSchema, verifyEd25519 } from "../authority.mjs";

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
      provider_correlation TEXT, evidence TEXT, receipt_envelope TEXT,
      receipt_signature TEXT, sandbox_id TEXT, exec_id TEXT)`);
  }
  claim({ authorization_id, mission_id, action, jti, exp, agora, plan_digest, config_digest, revision_sha }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const run = () => {
      // Autorizacao duravel unica: primeira acao fixa missao/plano/config/revisao;
      // divergencia posterior (outra missao/plano) e recusada antes do upstream.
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
        `INSERT INTO mission_claims (claim_key, authorization_id, mission_id, action, jti, state, exp, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'consumed', ?, ?, ?)
         ON CONFLICT(claim_key) DO NOTHING RETURNING claim_key, state`,
        key, authorization_id, mission_id, action, jti, exp, agora, agora);
      const rows = cur.toArray ? cur.toArray() : [];
      return rows.length === 1 ? { claimed: true, state: "consumed" } : { claimed: false };
    };
    try { return this.ctx.storage.transactionSync ? this.ctx.storage.transactionSync(run) : run(); }
    catch { return { claimed: false, conflict: true }; } // ex.: jti repetido em outra acao
  }
  transition({ authorization_id, mission_id, action, from, to, agora, provider_correlation = null,
      evidence = null, receipt_envelope = null, receipt_signature = null, sandbox_id = null, exec_id = null }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const cur = this.sql.exec(
      `UPDATE mission_claims SET state = ?, updated_at = ?,
         provider_correlation = COALESCE(?, provider_correlation), evidence = COALESCE(?, evidence),
         receipt_envelope = COALESCE(?, receipt_envelope),
         receipt_signature = COALESCE(?, receipt_signature),
         sandbox_id = COALESCE(?, sandbox_id), exec_id = COALESCE(?, exec_id)
       WHERE claim_key = ? AND state IN (${from.map(() => "?").join(",")}) RETURNING claim_key, state`,
      to, agora, provider_correlation, evidence, receipt_envelope, receipt_signature,
      sandbox_id, exec_id, key, ...from);
    const rows = cur.toArray ? cur.toArray() : [];
    return { updated: rows.length === 1, state: rows[0]?.state ?? null };
  }
  stateOf({ authorization_id, mission_id, action }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const cur = this.sql.exec(
      "SELECT state, provider_correlation, receipt_envelope, receipt_signature, sandbox_id, exec_id FROM mission_claims WHERE claim_key = ?", key);
    const rows = cur.toArray ? cur.toArray() : [];
    return rows[0] ?? null;
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST") return Response.json({ error: "rota_invalida" }, { status: 404 });
    let d; try { d = await request.json(); } catch { d = null; }
    if (!d || typeof d.authorization_id !== "string" || typeof d.mission_id !== "string"
        || typeof d.action !== "string")
      return Response.json({ error: "dados_invalidos" }, { status: 400 });
    const agora = Number.isInteger(d.agora) ? d.agora : Math.floor(Date.now() / 1000);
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
        evidence: typeof d.evidence === "string" ? d.evidence.slice(0, 512) : null,
        receipt_envelope: typeof d.receipt_envelope === "string" ? d.receipt_envelope.slice(0, 8192) : null,
        receipt_signature: typeof d.receipt_signature === "string" ? d.receipt_signature.slice(0, 512) : null,
        sandbox_id: typeof d.sandbox_id === "string" ? d.sandbox_id.slice(0, 128) : null,
        exec_id: typeof d.exec_id === "string" ? d.exec_id.slice(0, 128) : null });
      return Response.json(r, { status: r.updated ? 200 : 409 });
    }
    if (url.pathname === "/reconcile") {
      // Reconciliacao (consumed orfao ou uncertain) exige evidencia assinada por
      // autoridade independente; mera string nao basta; nunca libera retry.
      const ev = d.evidence_signed;
      if (!ev || typeof ev.provider_correlation !== "string" || !ev.provider_correlation
          || typeof ev.observed_state !== "string" || !Number.isInteger(ev.ts)
          || ev.authorization_id !== d.authorization_id || ev.mission_id !== d.mission_id
          || ev.action !== d.action || typeof d.evidence_signature !== "string"
          || !this.env?.RECONCILE_PUBLIC_KEY_JWK
          || !(await verifyEd25519(this.env.RECONCILE_PUBLIC_KEY_JWK, ev, d.evidence_signature)))
        return Response.json({ error: "evidencia_reconciliacao_invalida" }, { status: 400 });
      const r = this.transition({ ...d, from: ["uncertain", "consumed"], to: "reconciled", agora,
        provider_correlation: ev.provider_correlation.slice(0, 256),
        evidence: JSON.stringify(ev).slice(0, 1024) });
      return Response.json(r, { status: r.updated ? 200 : 409 });
    }
    if (url.pathname === "/state") {
      const s = this.stateOf(d);
      return Response.json(s ?? { state: null }, { status: s ? 200 : 404 });
    }
    return Response.json({ error: "rota_invalida" }, { status: 404 });
  }
}

async function doCall(env, path, payload) {
  if (!env?.ANTI_REPLAY) return null;
  try {
    const stub = env.ANTI_REPLAY.get(env.ANTI_REPLAY.idFromName(DO_NOME));
    return await stub.fetch(`https://anti-replay.internal${path}`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(payload) });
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
const HEADERS_OK = new Set(["apikey","authorization","content-type","prefer",
  "x-agencia-intention","x-agencia-signature","x-agencia-caller","x-agencia-caller-signature"]);

export async function validarIntencao(request, env, corpoTexto, agoraS = Math.floor(Date.now() / 1000)) {
  if (!env?.INTENTION_PUBLIC_KEY_JWK) return { ok: false, erro: "gateway_sem_chave_publica_intencao", status: 503 };
  if (!env?.RECEIPT_SIGNING_KEY_JWK) return { ok: false, erro: "gateway_sem_autoridade_recibo", status: 503 };
  if (!env?.ANTI_REPLAY) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  if (!env?.CC524_REVISION_SHA) return { ok: false, erro: "gateway_sem_revisao_fixada", status: 503 };
  if (!env?.CC524_TRUSTED_CONFIG_DIGEST) return { ok: false, erro: "gateway_sem_config_confiavel", status: 503 };
  if (!env?.CALLER_PUBLIC_KEY_JWK || !env?.CC524_CALLER_ID) return { ok: false, erro: "gateway_sem_autoridade_invocacao", status: 503 };
  if (!env?.CC524_USER_A_ID || !env?.CC524_USER_B_ID) return { ok: false, erro: "gateway_sem_binding_fixture", status: 503 };
  if (!env?.CC524_PUBLISHABLE_KEY) return { ok: false, erro: "gateway_sem_publishable_key", status: 503 };
  for (const [k] of request.headers)
    if (!HEADERS_OK.has(k.toLowerCase())) return { ok: false, erro: "header_nao_permitido", status: 401 };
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
  // Caller custodiante autenticado, autoridade de invocacao fixa.
  if (request.headers.get("x-agencia-caller") !== env.CC524_CALLER_ID)
    return { ok: false, erro: "caller_divergente", status: 401 };
  const callerPayload = { caller_id: env.CC524_CALLER_ID, authorization_id: intencao.authorization_id,
    mission_id: intencao.mission_id, action: intencao.action, jti: intencao.jti };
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
  // Uso unico duravel por autorizacao+missao+acao, consumido ANTES do upstream.
  const claim = await doCall(env, "/claim", { authorization_id: intencao.authorization_id,
    mission_id: intencao.mission_id, action: intencao.action, jti: intencao.jti,
    exp: intencao.exp, agora: agoraS, plan_digest: intencao.plan_digest,
    config_digest: intencao.config_digest, revision_sha: intencao.revision_sha });
  if (!claim) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  if (claim.status === 409) return { ok: false, erro: "missao_ja_consumida", status: 409 };
  if (claim.status !== 200) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  return { ok: true, intencao };
}

async function emitirRecibo(env, intencao, { method, path, status, count, classification, corpoBuf }) {
  const recibo = { v: 1, authorization_id: intencao.authorization_id, mission_id: intencao.mission_id,
    action: intencao.action, identity: intencao.identity, jti: intencao.jti,
    intention_digest: await sha256Hex(canonicalJson(intencao)),
    config_digest: intencao.config_digest, plan_digest: intencao.plan_digest,
    revision_sha: intencao.revision_sha, method, path, status, count, classification,
    body_sha256: await sha256Hex(corpoBuf),
    sandbox_id: env.CC524_SANDBOX_ID ?? null, exec_id: env.CC524_EXEC_ID ?? null,
    ts: new Date().toISOString() };
  const bruto = b64urlJson(recibo);
  return { bruto, assinatura: await signEd25519(env.RECEIPT_SIGNING_KEY_JWK, recibo) };
}

export async function handle(request, env = {}, fetchImpl = fetch) {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/__agencia_health") {
    return Response.json({ status: "ok", mode: "gateway-custodiante-candidato", host: HOST,
      gateway: GATEWAY_URL, intention_authority_configured: Boolean(env.INTENTION_PUBLIC_KEY_JWK),
      receipt_authority_configured: Boolean(env.RECEIPT_SIGNING_KEY_JWK),
      anti_replay_configured: Boolean(env.ANTI_REPLAY),
      revision_pinned: Boolean(env.CC524_REVISION_SHA), authenticated_test: false });
  }
  if (!rotaPermitida(request.method, url))
    return Response.json({ error: "contrato_violado" }, { status: 403 });
  const corpoBuf = ["GET", "HEAD"].includes(request.method)
    ? new ArrayBuffer(0) : await request.arrayBuffer();
  const corpoTexto = new TextDecoder().decode(corpoBuf);
  const v = await validarIntencao(request, env, corpoTexto);
  if (!v.ok) return Response.json({ error: v.erro }, { status: v.status ?? 401 });
  const intencao = v.intencao;
  const headers = new Headers(request.headers);
  for (const h of ["host", "x-agencia-intention", "x-agencia-signature", "x-agencia-caller", "x-agencia-caller-signature"]) headers.delete(h);
  const agora = Math.floor(Date.now() / 1000);
  // Finalizacao duravel: transicao + envelope assinado persistidos no DO e
  // CONFIRMADOS antes de qualquer sucesso. Falha => uncertain persistido ou
  // erro com envelope no corpo (evidencia preservada), nunca sucesso.
  const finalizar = async ({ to, evidence, status, count, classification, corpoBuf }) => {
    let rec;
    try { rec = await emitirRecibo(env, intencao, { method: request.method,
      path: url.pathname + url.search, status, count, classification, corpoBuf }); }
    catch { rec = null; }
    if (rec) {
      const r = await doCall(env, "/transition", { authorization_id: intencao.authorization_id,
        mission_id: intencao.mission_id, action: intencao.action, to, agora, evidence,
        receipt_envelope: rec.bruto, receipt_signature: rec.assinatura,
        sandbox_id: env.CC524_SANDBOX_ID ?? null, exec_id: env.CC524_EXEC_ID ?? null });
      let ok = false;
      try { ok = r?.status === 200 && (await r.clone().json()).updated === true; } catch {}
      if (ok) return { ok: true, rec };
    }
    // Falha de commit/transicao/assinatura apos consumo: classifica uncertain
    // persistentemente com recibo uncertain; se nem isso confirmar, devolve
    // envelope no corpo para o caller preservar a evidencia.
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    let recU = null;
    try { recU = await emitirRecibo(env, intencao, { method: request.method,
      path: url.pathname + url.search, status, count: null,
      classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody }); } catch {}
    if (recU) {
      const r2 = await doCall(env, "/transition", { authorization_id: intencao.authorization_id,
        mission_id: intencao.mission_id, action: intencao.action, to: "uncertain", agora,
        evidence: "TRANSITION_OR_RECEIPT_UNCONFIRMED", receipt_envelope: recU.bruto,
        receipt_signature: recU.assinatura, sandbox_id: env.CC524_SANDBOX_ID ?? null,
        exec_id: env.CC524_EXEC_ID ?? null });
      let ok2 = false;
      try { ok2 = r2?.status === 200 && (await r2.clone().json()).updated === true; } catch {}
      return { ok: false, rec: recU, persisted: ok2, erroBody };
    }
    return { ok: false, rec: null, persisted: false, erroBody };
  };
  const respostaIncerta = (fin) => new Response(fin.erroBody, { status: 502, headers: {
    "content-type": "application/json",
    ...(fin.rec ? { "x-agencia-receipt": fin.rec.bruto,
      "x-agencia-receipt-signature": fin.rec.assinatura } : {}) } });
  let resp;
  try {
    resp = await fetchImpl(`https://${HOST}${url.pathname}${url.search}`, {
      method: request.method, headers,
      body: ["GET", "HEAD"].includes(request.method) ? undefined : corpoBuf,
      redirect: "manual" });
  } catch {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    const fin = await finalizar({ to: "uncertain", evidence: "UPSTREAM_NETWORK_ERROR",
      status: 0, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return fin.ok ? new Response(erroBody, { status: 502, headers: {
      "content-type": "application/json", "x-agencia-receipt": fin.rec.bruto,
      "x-agencia-receipt-signature": fin.rec.assinatura } }) : respostaIncerta(fin);
  }
  if (resp.status >= 300 && resp.status < 400) {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "redirect_recusado" }));
    const fin = await finalizar({ to: "uncertain", evidence: "UPSTREAM_REDIRECT_REFUSED",
      status: resp.status, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return fin.ok ? new Response(erroBody, { status: 502, headers: {
      "content-type": "application/json", "x-agencia-receipt": fin.rec.bruto,
      "x-agencia-receipt-signature": fin.rec.assinatura } }) : respostaIncerta(fin);
  }
  let corpoSaida;
  try { corpoSaida = request.method === "HEAD" ? null : await resp.arrayBuffer(); }
  catch {
    const erroBody = new TextEncoder().encode(JSON.stringify({ error: "efeito_incerto" }));
    const fin = await finalizar({ to: "uncertain", evidence: "UPSTREAM_BODY_READ_FAILED",
      status: resp.status, count: null, classification: "EFFECT_UNCERTAIN", corpoBuf: erroBody });
    return respostaIncerta(fin.ok ? { ...fin, erroBody } : fin);
  }
  const cr = /^(?:\d+-\d+|\*)\/(\d+)$/.exec(resp.headers.get("content-range") || "");
  const count = cr ? Number(cr[1]) : null;
  const incerto = resp.status >= 500;
  const fin = await finalizar({ to: incerto ? "uncertain" : "completed",
    evidence: `HTTP_${resp.status}`, status: resp.status, count,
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
