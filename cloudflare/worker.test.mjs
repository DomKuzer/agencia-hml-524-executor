import assert from "node:assert";
import { handle, rotaPermitida, assinar, AntiReplayDO } from "./worker.js";

const base = "https://gateway.exemplo";

// Mock DO+SQLite: backing compartilhado simula a tabela SQLite persistente;
// nova instancia do DO sobre o mesmo backing simula reinicio do isolate/objeto.
function mockSql(backing) {
  return { exec(sql, ...params) {
    if (sql.startsWith("CREATE")) return { rowsWritten: 0 };
    if (sql.startsWith("DELETE")) {
      let n = 0; for (const [jti, row] of backing) if (row.exp <= params[0]) { backing.delete(jti); n++; }
      return { rowsWritten: n };
    }
    if (sql.startsWith("INSERT OR IGNORE")) {
      const [jti, exp, consumed_at] = params;
      if (backing.has(jti)) return { rowsWritten: 0 };
      backing.set(jti, { exp, consumed_at }); return { rowsWritten: 1 };
    }
    throw new Error(`SQL nao simulado: ${sql}`);
  } };
}
function mockNamespace(backing = new Map()) {
  return { backing,
    idFromName: (nome) => nome,
    get: () => ({ fetch: (url, init) => new AntiReplayDO(
      { storage: { sql: mockSql(backing), transactionSync: (fn) => fn() } }, {})
      .fetch(new Request(url, init)) }) };
}
const antiReplay = mockNamespace();
const env = { INTENTION_HMAC_KEY: "chave-teste-intencao", RECEIPT_HMAC_KEY: "chave-teste-recibo", ANTI_REPLAY: antiReplay };
assert.equal(rotaPermitida("GET", new URL(`${base}/auth/v1/user`)), true);
assert.equal(rotaPermitida("DELETE", new URL(`${base}/auth/v1/user`)), false);
assert.equal(rotaPermitida("HEAD", new URL(`${base}/rest/v1/channel_connections?select=token_secret_ref&organization_id=eq.o1`)), true);
assert.equal(rotaPermitida("GET", new URL(`${base}/rest/v1/channel_connections?select=token_secret_ref`)), false);

const enc = new TextEncoder();
const b64url = (b) => Buffer.from(b).toString("base64url");
async function sha256Hex(buf) {
  const h = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function pedidoIntencao(method, path, body = "", jti = crypto.randomUUID()) {
  const agora = Math.floor(Date.now() / 1000);
  const intencao = { jti, iat: agora, exp: agora + 60, method, path, identity: "A", mission: "m1",
    body_sha256: await sha256Hex(enc.encode(body)) };
  const bruto = b64url(JSON.stringify(intencao));
  return new Request(`${base}${path}`, { method, body: body || undefined,
    headers: { "x-agencia-intention": bruto,
      "x-agencia-signature": await assinar(env.INTENTION_HMAC_KEY, bruto) } });
}

let chamado = null;
const fake = async (url, init) => {
  chamado = { url, method: init.method, redirect: init.redirect,
    intencaoVazou: new Headers(init.headers).has("x-agencia-intention") };
  return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
};

// sem intencao: 401, upstream nao chamado
let r = await handle(new Request(`${base}/auth/v1/user`), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);

// com intencao valida: encaminha, recibo assinado, intencao nao vaza
const req = await pedidoIntencao("GET", "/auth/v1/user", "", "jti-teste-1");
r = await handle(req, env, fake);
assert.equal(r.status, 200);
assert.equal(chamado.url, "https://jdwddzodccebgaskzpnd.supabase.co/auth/v1/user");
assert.equal(chamado.redirect, "manual"); assert.equal(chamado.intencaoVazou, false);
assert.ok(r.headers.get("x-agencia-receipt")); assert.ok(r.headers.get("x-agencia-receipt-signature"));

// replay do mesmo jti: 401
r = await handle(await pedidoIntencao("GET", "/auth/v1/user", "", "jti-teste-1"), env, fake);
assert.equal(r.status, 401);

// redirect upstream recusado
const fakeRedirect = async () => new Response(null, { status: 302, headers: { location: "https://example.com" } });
r = await handle(await pedidoIntencao("GET", "/auth/v1/user"), env, fakeRedirect);
assert.equal(r.status, 502);

// health sem upstream
r = await handle(new Request(`${base}/__agencia_health`), env, async () => { throw new Error("nao chamar"); });
assert.equal(r.status, 200);

// concorrencia: 20 pedidos simultaneos com o mesmo jti -> exatamente 1 vence
const pedidos = await Promise.all(Array.from({ length: 20 }, () =>
  pedidoIntencao("GET", "/auth/v1/user", "", "jti-concorrencia")));
const respostas = await Promise.all(pedidos.map((q) => handle(q, env, fake)));
assert.equal(respostas.filter((x) => x.status === 200).length, 1);
assert.equal(respostas.filter((x) => x.status === 401).length, 19);

// persistencia apos reinicio: nova instancia/namespace sobre o mesmo backing SQLite
const envReiniciado = { ...env, ANTI_REPLAY: mockNamespace(antiReplay.backing) };
r = await handle(await pedidoIntencao("GET", "/auth/v1/user", "", "jti-concorrencia"), envReiniciado, fake);
assert.equal(r.status, 401);

// sem binding ANTI_REPLAY: fail-closed 503, upstream nao chamado
chamado = null;
r = await handle(await pedidoIntencao("GET", "/auth/v1/user"), { ...env, ANTI_REPLAY: undefined }, fake);
assert.equal(r.status, 503); assert.equal(chamado, null);

// expiracao/limpeza: jti antigo alem da retencao e removido no consumo seguinte
const agoraS = Math.floor(Date.now() / 1000);
antiReplay.backing.set("jti-velho", { exp: agoraS - 7200, consumed_at: agoraS - 7260 });
r = await handle(await pedidoIntencao("GET", "/auth/v1/user", "", "jti-novo-limpeza"), env, fake);
assert.equal(r.status, 200); assert.equal(antiReplay.backing.has("jti-velho"), false);
assert.equal(antiReplay.backing.has("jti-novo-limpeza"), true);

console.log("cloudflare worker candidato: verificacoes OK (upstream ficticio)");
