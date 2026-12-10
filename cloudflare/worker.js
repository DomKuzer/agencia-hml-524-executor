// Gateway Cloudflare candidato operacional #524 (substitui Hello World na candidata; NAO publicado).
// Contrato fechado HML + intencao aprovada de uso unico + anti-replay + recibo assinado HMAC.
// Segredos somente via bindings (env.INTENTION_HMAC_KEY / env.RECEIPT_HMAC_KEY); nenhum valor no codigo.
// LIMITE: anti-replay em memoria do isolate; durabilidade entre isolates exige Durable Object/KV
// provisionado pelo administrador (nao provisionado nesta etapa, sem custo assumido).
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
  // token_secret_ref: somente HEAD de negacao, sem corpo
  "/rest/v1/channel_connections": new Set(["organization_id", "token_secret_ref"]),
};
const JANELA_S = 120;

const RETENCAO_S = 3600; // mantem jti consumido 1h apos exp antes da limpeza
const DO_NOME = "agencia-hml-524-anti-replay"; // instancia unica: autoridade global de uso unico

// Durable Object SQLite: single-threaded por id, storage persistente entre reinicios/isolates.
export class AntiReplayDO {
  constructor(ctx, env) {
    this.ctx = ctx; this.env = env;
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS consumed_jti (
      jti TEXT PRIMARY KEY, exp INTEGER NOT NULL, consumed_at INTEGER NOT NULL)`);
    this.sql.exec("CREATE INDEX IF NOT EXISTS idx_consumed_jti_exp ON consumed_jti(exp)");
  }
  // Consumo atomico: INSERT OR IGNORE + rowsWritten decide vencedor; transacao quando disponivel.
  consume(jti, exp, agoraS) {
    const executar = () => {
      this.sql.exec("DELETE FROM consumed_jti WHERE exp <= ?", agoraS - RETENCAO_S);
      const cur = this.sql.exec(
        "INSERT OR IGNORE INTO consumed_jti (jti, exp, consumed_at) VALUES (?, ?, ?)",
        jti, exp, agoraS);
      return cur.rowsWritten === 1;
    };
    return this.ctx.storage.transactionSync ? this.ctx.storage.transactionSync(executar) : executar();
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/consume")
      return Response.json({ error: "rota_invalida" }, { status: 404 });
    let dados; try { dados = await request.json(); } catch { dados = null; }
    if (!dados || typeof dados.jti !== "string" || !dados.jti || dados.jti.length > 256
        || !Number.isInteger(dados.exp) || !Number.isInteger(dados.agora))
      return Response.json({ error: "dados_invalidos" }, { status: 400 });
    const consumido = this.consume(dados.jti, dados.exp, dados.agora);
    return Response.json({ consumed: consumido }, { status: consumido ? 200 : 409 });
  }
  async alarm() { // limpeza periodica opcional (agendada pelo administrador/runtime)
    const agoraS = Math.floor(Date.now() / 1000);
    this.sql.exec("DELETE FROM consumed_jti WHERE exp <= ?", agoraS - RETENCAO_S);
  }
}

async function consumirJti(env, jti, exp, agoraS) {
  if (!env?.ANTI_REPLAY) return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  try {
    const stub = env.ANTI_REPLAY.get(env.ANTI_REPLAY.idFromName(DO_NOME));
    const r = await stub.fetch("https://anti-replay.internal/consume", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jti, exp, agora: agoraS }) });
    if (r.status === 200) return { ok: true };
    if (r.status === 409) return { ok: false, erro: "replay", status: 401 };
    return { ok: false, erro: "anti_replay_indisponivel", status: 503 };
  } catch { return { ok: false, erro: "anti_replay_indisponivel", status: 503 }; }
}

export function rotaPermitida(metodo, url) {
  if (EXATAS.has(`${metodo} ${url.pathname}${url.search}`)) return true;
  if (metodo !== "HEAD" || !(url.pathname in FILTROS)) return false;
  const chaves = [...url.searchParams.keys()];
  if (new Set(chaves).size !== chaves.length || !chaves.includes("select")) return false;
  for (const [k, v] of url.searchParams) {
    if (!FILTROS[url.pathname].has(k)) return false;
    if (k === "select" && !SELECT_OK[url.pathname].has(v)) return false;
    if (k === "status" && !["active", "eq.active"].includes(v)) return false;
    if (k !== "select" && !/^(eq\.)?[A-Za-z0-9._-]{1,128}$/.test(v)) return false;
  }
  return true;
}

const enc = new TextEncoder();
function b64urlParaBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
function bytesParaB64url(b) {
  return btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function hmac(chave, dados) {
  const k = await crypto.subtle.importKey("raw", enc.encode(chave), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  return k;
}
export async function assinar(chave, texto) {
  const k = await hmac(chave);
  return bytesParaB64url(await crypto.subtle.sign("HMAC", k, enc.encode(texto)));
}
async function verificar(chave, texto, assinaturaB64) {
  try {
    const k = await hmac(chave);
    return await crypto.subtle.verify("HMAC", k, b64urlParaBytes(assinaturaB64), enc.encode(texto));
  } catch { return false; }
}
async function sha256Hex(buf) {
  const h = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// Intencao: header X-Agencia-Intention = b64url(JSON{jti,iat,exp,method,path,body_sha256,identity,mission})
// Assinatura: X-Agencia-Signature = HMAC-SHA256(INTENTION_HMAC_KEY, intentionB64)
export async function validarIntencao(request, env, corpoBuf, agoraS = Math.floor(Date.now() / 1000)) {
  if (!env?.INTENTION_HMAC_KEY) return { ok: false, erro: "gateway_sem_chave_intencao" };
  const bruto = request.headers.get("x-agencia-intention");
  const assinatura = request.headers.get("x-agencia-signature");
  if (!bruto || !assinatura) return { ok: false, erro: "intencao_ausente" };
  if (!(await verificar(env.INTENTION_HMAC_KEY, bruto, assinatura))) return { ok: false, erro: "assinatura_invalida" };
  let intencao;
  try { intencao = JSON.parse(new TextDecoder().decode(b64urlParaBytes(bruto))); }
  catch { return { ok: false, erro: "intencao_malformada" }; }
  const url = new URL(request.url);
  if (intencao.method !== request.method || intencao.path !== url.pathname + url.search)
    return { ok: false, erro: "intencao_divergente" };
  if (!["A", "B"].includes(intencao.identity)) return { ok: false, erro: "identidade_fora_ab" };
  if (!(intencao.exp > agoraS && intencao.iat <= agoraS + 30 && intencao.exp - intencao.iat <= JANELA_S))
    return { ok: false, erro: "janela_expirada" };
  if (intencao.body_sha256 !== (await sha256Hex(corpoBuf))) return { ok: false, erro: "corpo_divergente" };
  if (typeof intencao.jti !== "string" || !intencao.jti || intencao.jti.length > 256)
    return { ok: false, erro: "intencao_malformada" };
  const consumo = await consumirJti(env, intencao.jti, intencao.exp, agoraS); // consome antes do upstream
  if (!consumo.ok) return consumo;
  return { ok: true, intencao };
}

export async function handle(request, env = {}, fetchImpl = fetch) {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/__agencia_health") {
    return Response.json({ status: "ok", mode: "gateway-candidato", host: HOST,
      intention_key_configured: Boolean(env.INTENTION_HMAC_KEY),
      receipt_key_configured: Boolean(env.RECEIPT_HMAC_KEY),
      anti_replay_configured: Boolean(env.ANTI_REPLAY), authenticated_test: false });
  }
  if (!rotaPermitida(request.method, url))
    return Response.json({ error: "contrato_violado" }, { status: 403 });
  const corpoBuf = ["GET", "HEAD"].includes(request.method)
    ? new ArrayBuffer(0) : await request.arrayBuffer();
  const v = await validarIntencao(request, env, corpoBuf);
  if (!v.ok) return Response.json({ error: v.erro }, { status: v.status ?? 401 });
  const headers = new Headers(request.headers);
  for (const h of ["host", "x-agencia-intention", "x-agencia-signature"]) headers.delete(h);
  const resp = await fetchImpl(`https://${HOST}${url.pathname}${url.search}`, {
    method: request.method, headers,
    body: ["GET", "HEAD"].includes(request.method) ? undefined : corpoBuf,
    redirect: "manual",
  });
  if (resp.status >= 300 && resp.status < 400)
    return Response.json({ error: "redirect_recusado" }, { status: 502 });
  const saida = new Headers(resp.headers);
  saida.delete("location"); saida.delete("set-cookie");
  const corpoSaida = request.method === "HEAD" ? null : await resp.arrayBuffer();
  if (env.RECEIPT_HMAC_KEY) {
    const recibo = { jti: v.intencao.jti, mission: v.intencao.mission, identity: v.intencao.identity,
      method: request.method, path: url.pathname, status: resp.status,
      ts: new Date().toISOString(), body_sha256: await sha256Hex(corpoSaida ?? new ArrayBuffer(0)) };
    const bruto = bytesParaB64url(enc.encode(JSON.stringify(recibo)));
    saida.set("x-agencia-receipt", bruto);
    saida.set("x-agencia-receipt-signature", await assinar(env.RECEIPT_HMAC_KEY, bruto));
  }
  return new Response(corpoSaida, { status: resp.status, headers: saida });
}

export default { fetch: (request, env) => handle(request, env) };
