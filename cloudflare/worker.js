// Gateway custodiante candidato #524 (NAO publicado). Correcao 7593335569 item 3:
// intencao Ed25519 de autoridade externa separada (so chave publica aqui),
// uso unico duravel por autorizacao+missao+acao no DO SQLite, recibo obrigatorio
// assinado por autoridade de recibo distinta (chave privada so neste dominio),
// corpo Auth nunca entra em recibo/log. Sem chave/binding: fail-closed antes do upstream.
import { GATEWAY_URL, canonicalJson, requestDigest, sha256Hex, signEd25519,
  validateIntentionSchema, verifyEd25519 } from "../authority.mjs";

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
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mission_claims (
      claim_key TEXT PRIMARY KEY, authorization_id TEXT NOT NULL, mission_id TEXT NOT NULL,
      action TEXT NOT NULL, jti TEXT NOT NULL UNIQUE, state TEXT NOT NULL,
      exp INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      provider_correlation TEXT, evidence TEXT)`);
  }
  claim({ authorization_id, mission_id, action, jti, exp, agora }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const run = () => {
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
  transition({ authorization_id, mission_id, action, from, to, agora, provider_correlation = null, evidence = null }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const cur = this.sql.exec(
      `UPDATE mission_claims SET state = ?, updated_at = ?,
         provider_correlation = COALESCE(?, provider_correlation), evidence = COALESCE(?, evidence)
       WHERE claim_key = ? AND state IN (${from.map(() => "?").join(",")}) RETURNING claim_key, state`,
      to, agora, provider_correlation, evidence, key, ...from);
    const rows = cur.toArray ? cur.toArray() : [];
    return { updated: rows.length === 1, state: rows[0]?.state ?? null };
  }
  stateOf({ authorization_id, mission_id, action }) {
    const key = `${authorization_id}\n${mission_id}\n${action}`;
    const cur = this.sql.exec(
      "SELECT state, provider_correlation FROM mission_claims WHERE claim_key = ?", key);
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
        evidence: typeof d.evidence === "string" ? d.evidence.slice(0, 512) : null });
      return Response.json(r, { status: r.updated ? 200 : 409 });
    }
    if (url.pathname === "/reconcile") {
      // Efeito incerto so sai de 'uncertain' com correlacao do provedor; nunca libera retry.
      if (typeof d.provider_correlation !== "string" || !d.provider_correlation)
        return Response.json({ error: "correlacao_provedor_obrigatoria" }, { status: 400 });
      const r = this.transition({ ...d, from: ["uncertain"], to: "reconciled", agora,
        provider_correlation: d.provider_correlation.slice(0, 256) });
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

function jwtSub(headers) {
  const auth = headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  try {
    const payload = JSON.parse(new TextDecoder().decode(
      Uint8Array.from(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")),
        (c) => c.charCodeAt(0))));
    return payload.sub ?? null;
  } catch { return null; }
}

export async function validarIntencao(request, env, corpoTexto, agoraS = Math.floor(Date.now() / 1000)) {
  if (!env?.INTENTION_PUBLIC_KEY_JWK) return { ok: false, erro: "gateway_sem_chave_publica_intencao", status: 503 };
  if (!env?.RECEIPT_SIGNING_KEY_JWK) return { ok: false, erro: "gateway_sem_autoridade_recibo", status: 503 };
  if (!env?.ANTI_REPLAY) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  if (!env?.CC524_REVISION_SHA) return { ok: false, erro: "gateway_sem_revisao_fixada", status: 503 };
  const bruto = request.headers.get("x-agencia-intention");
  const assinatura = request.headers.get("x-agencia-signature");
  if (!bruto || !assinatura) return { ok: false, erro: "intencao_ausente", status: 401 };
  let intencao;
  try { intencao = JSON.parse(new TextDecoder().decode(
    Uint8Array.from(atob(bruto.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)))); }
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
  const digest = await requestDigest({ method: request.method, path: intencao.path,
    identity: intencao.identity, action: intencao.action, bodyText: corpoTexto });
  if (digest !== intencao.request_digest) return { ok: false, erro: "digest_divergente", status: 401 };
  // Vinculo identidade<->fixture quando derivavel sem segredo.
  const esperadoId = env[`CC524_USER_${intencao.identity}_ID`];
  const sub = jwtSub(request.headers);
  if (sub && esperadoId && sub !== esperadoId)
    return { ok: false, erro: "identidade_fixture_divergente", status: 401 };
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
    exp: intencao.exp, agora: agoraS });
  if (!claim) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  if (claim.status === 409) return { ok: false, erro: "missao_ja_consumida", status: 409 };
  if (claim.status !== 200) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  return { ok: true, intencao };
}

async function emitirRecibo(env, intencao, { method, path, status, count, classification, corpoBuf }) {
  const recibo = { v: 1, authorization_id: intencao.authorization_id, mission_id: intencao.mission_id,
    action: intencao.action, identity: intencao.identity, jti: intencao.jti,
    intention_digest: await sha256Hex(canonicalJson(intencao)),
    revision_sha: intencao.revision_sha, method, path, status, count, classification,
    body_sha256: await sha256Hex(corpoBuf), ts: new Date().toISOString() };
  const bruto = Buffer.from(JSON.stringify(recibo)).toString("base64url");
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
  for (const h of ["host", "x-agencia-intention", "x-agencia-signature"]) headers.delete(h);
  const agora = Math.floor(Date.now() / 1000);
  const transitar = (to, evidence) => doCall(env, "/transition",
    { authorization_id: intencao.authorization_id, mission_id: intencao.mission_id,
      action: intencao.action, to, agora, evidence });
  let resp;
  try {
    resp = await fetchImpl(`https://${HOST}${url.pathname}${url.search}`, {
      method: request.method, headers,
      body: ["GET", "HEAD"].includes(request.method) ? undefined : corpoBuf,
      redirect: "manual" });
  } catch {
    await transitar("uncertain", "UPSTREAM_NETWORK_ERROR");
    const rec = await emitirRecibo(env, intencao, { method: request.method,
      path: url.pathname + url.search, status: 0, count: null,
      classification: "EFFECT_UNCERTAIN", corpoBuf: new ArrayBuffer(0) });
    return Response.json({ error: "efeito_incerto" }, { status: 502, headers: {
      "x-agencia-receipt": rec.bruto, "x-agencia-receipt-signature": rec.assinatura } });
  }
  if (resp.status >= 300 && resp.status < 400) {
    await transitar("uncertain", "UPSTREAM_REDIRECT_REFUSED");
    const rec = await emitirRecibo(env, intencao, { method: request.method,
      path: url.pathname + url.search, status: resp.status, count: null,
      classification: "EFFECT_UNCERTAIN", corpoBuf: new ArrayBuffer(0) });
    return Response.json({ error: "redirect_recusado" }, { status: 502, headers: {
      "x-agencia-receipt": rec.bruto, "x-agencia-receipt-signature": rec.assinatura } });
  }
  const corpoSaida = request.method === "HEAD" ? null : await resp.arrayBuffer();
  const cr = /^(?:\d+-\d+|\*)\/(\d+)$/.exec(resp.headers.get("content-range") || "");
  const count = cr ? Number(cr[1]) : null;
  // Negativa HTTP observada (4xx) e conclusao, nao incerteza; 5xx = efeito incerto.
  const incerto = resp.status >= 500;
  await transitar(incerto ? "uncertain" : "completed", `HTTP_${resp.status}`);
  const rec = await emitirRecibo(env, intencao, { method: request.method,
    path: url.pathname + url.search, status: resp.status, count,
    classification: incerto ? "EFFECT_UNCERTAIN" : (resp.status >= 400 ? "HTTP_NEGATIVE_OBSERVED" : "HTTP_OBSERVED"),
    corpoBuf: corpoSaida ?? new ArrayBuffer(0) });
  const saida = new Headers(resp.headers);
  saida.delete("location"); saida.delete("set-cookie");
  saida.set("x-agencia-receipt", rec.bruto);
  saida.set("x-agencia-receipt-signature", rec.assinatura);
  return new Response([204, 304].includes(resp.status) ? null : corpoSaida, { status: resp.status, headers: saida });
}

export default { fetch: (request, env) => handle(request, env) };
