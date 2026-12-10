import assert from "node:assert";
import { handle, rotaPermitida, AntiReplayDO } from "./worker.js";
import { GATEWAY_URL, configDigest, requestDigest, signEd25519 } from "../authority.mjs";
import { mockNamespace } from "../tests/helpers.mjs";

const base = GATEWAY_URL;
const SHA = "a".repeat(40);
async function keypair() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  return { pub: await crypto.subtle.exportKey("jwk", kp.publicKey),
           priv: await crypto.subtle.exportKey("jwk", kp.privateKey) };
}
const intentionAuth = await keypair();
const receiptAuth = await keypair();
const backing = new Map();
const env = { INTENTION_PUBLIC_KEY_JWK: intentionAuth.pub,
  RECEIPT_SIGNING_KEY_JWK: receiptAuth.priv, CC524_REVISION_SHA: SHA,
  ANTI_REPLAY: mockNamespace(AntiReplayDO, backing) };

assert.equal(rotaPermitida("GET", new URL(`${base}/auth/v1/user`)), true);
assert.equal(rotaPermitida("DELETE", new URL(`${base}/auth/v1/user`)), false);
assert.equal(rotaPermitida("HEAD", new URL(`${base}/rest/v1/channel_connections?select=token_secret_ref&organization_id=eq.00000000-0000-4000-8000-000000000011`)), true);
assert.equal(rotaPermitida("GET", new URL(`${base}/rest/v1/channel_connections?select=token_secret_ref`)), false);

let seq = 0;
async function pedido({ mission = "m1", action = "A_AUTH_USER", jti = `jti-${++seq}`,
    method = "GET", path = "/auth/v1/user", body = "" } = {}) {
  const agora = Math.floor(Date.now() / 1000);
  const payload = { v: 1, authorization_id: "auth-1", mission_id: mission, action,
    identity: "A", method, path,
    request_digest: await requestDigest({ method, path, identity: "A", action, bodyText: body }),
    config_digest: "c".repeat(64), revision_sha: SHA, aud: GATEWAY_URL,
    jti, iat: agora, exp: agora + 600 };
  return new Request(`${base}${path}`, { method, body: body || undefined, headers: {
    "x-agencia-intention": Buffer.from(JSON.stringify(payload)).toString("base64url"),
    "x-agencia-signature": await signEd25519(intentionAuth.priv, payload) } });
}
let chamado = null;
const fake = async (url, init) => { chamado = { url, method: init.method, redirect: init.redirect,
  intencaoVazou: new Headers(init.headers).has("x-agencia-intention") };
  return Response.json({ ok: true }); };

// sem intencao: 401, upstream nao chamado
let r = await handle(new Request(`${base}/auth/v1/user`), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);

// intencao valida de autoridade externa: encaminha, recibo obrigatorio assinado
r = await handle(await pedido({ jti: "jti-teste-1" }), env, fake);
assert.equal(r.status, 200);
assert.equal(chamado.url, "https://jdwddzodccebgaskzpnd.supabase.co/auth/v1/user");
assert.equal(chamado.redirect, "manual"); assert.equal(chamado.intencaoVazou, false);
assert.ok(r.headers.get("x-agencia-receipt")); assert.ok(r.headers.get("x-agencia-receipt-signature"));

// repeticao mesma autorizacao+missao+acao com JTI NOVO: 409, upstream nao chamado
chamado = null;
r = await handle(await pedido({ jti: "jti-diferente" }), env, fake);
assert.equal(r.status, 409); assert.equal(chamado, null);

// redirect upstream: 502 + estado uncertain persistido
const fakeRedirect = async () => new Response(null, { status: 302, headers: { location: "https://example.com" } });
r = await handle(await pedido({ mission: "m-redirect" }), env, fakeRedirect);
assert.equal(r.status, 502);
assert.equal([...backing.values()].find((x) => x.mission_id === "m-redirect").state, "uncertain");

// health sem upstream
r = await handle(new Request(`${base}/__agencia_health`), env, async () => { throw new Error("nao chamar"); });
assert.equal(r.status, 200);

// concorrencia: 20 pedidos mesma missao/acao (JTIs distintos) -> exatamente 1 vence
const pedidos = await Promise.all(Array.from({ length: 20 }, () => pedido({ mission: "m-concorrencia" })));
const respostas = await Promise.all(pedidos.map((q) => handle(q, env, fake)));
assert.equal(respostas.filter((x) => x.status === 200).length, 1);
assert.equal(respostas.filter((x) => x.status === 409).length, 19);

// persistencia apos reinicio: nova instancia sobre o mesmo backing SQLite
const envReiniciado = { ...env, ANTI_REPLAY: mockNamespace(AntiReplayDO, backing) };
r = await handle(await pedido({ mission: "m-concorrencia" }), envReiniciado, fake);
assert.equal(r.status, 409);

// fail-closed sem binding / sem autoridade de recibo: 503, upstream nao chamado
chamado = null;
r = await handle(await pedido({ mission: "m-sem-do" }), { ...env, ANTI_REPLAY: undefined }, fake);
assert.equal(r.status, 503); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-sem-recibo" }), { ...env, RECEIPT_SIGNING_KEY_JWK: undefined }, fake);
assert.equal(r.status, 503); assert.equal(chamado, null);

console.log("cloudflare worker candidato: verificacoes OK (upstream ficticio)");
