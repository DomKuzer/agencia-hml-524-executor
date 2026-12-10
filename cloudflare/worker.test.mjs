import assert from "node:assert";
import { handle, rotaPermitida, AntiReplayDO } from "./worker.js";
import { GATEWAY_URL, b64urlJson, planDigest, requestDigest, sha256Hex, signEd25519 } from "../authority.mjs";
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
const callerAuth = await keypair();
const reconcileAuth = await keypair();
const backing = { claims: new Map(), authorizations: new Map() };
const CFG_DIGEST = "c".repeat(64);
const USER_A = "00000000-0000-4000-8000-000000000001";
const USER_B = "00000000-0000-4000-8000-000000000002";
const jwtA = `h.${b64urlJson({ sub: USER_A, session_id: "00000000-0000-4000-8000-000000000099",
  role: "authenticated", iss: "https://jdwddzodccebgaskzpnd.supabase.co/auth/v1" })}.s`;
const env = { INTENTION_PUBLIC_KEY_JWK: intentionAuth.pub,
  RECEIPT_SIGNING_KEY_JWK: receiptAuth.priv, CC524_REVISION_SHA: SHA,
  CC524_TRUSTED_CONFIG_DIGEST: CFG_DIGEST, CC524_PUBLISHABLE_KEY: "sb_publishable_teste",
  CALLER_PUBLIC_KEY_JWK: callerAuth.pub, CC524_CALLER_ID: "custodian-caller-1",
  CC524_USER_A_ID: USER_A, CC524_USER_B_ID: USER_B,
  CC524_SANDBOX_ID: "sbx-teste", CC524_EXEC_ID: "exec-teste" };
env.ANTI_REPLAY = mockNamespace(AntiReplayDO, backing, { RECONCILE_PUBLIC_KEY_JWK: reconcileAuth.pub });

assert.equal(rotaPermitida("GET", new URL(`${base}/auth/v1/user`)), true);
assert.equal(rotaPermitida("DELETE", new URL(`${base}/auth/v1/user`)), false);
assert.equal(rotaPermitida("HEAD", new URL(`${base}/rest/v1/channel_connections?select=token_secret_ref&organization_id=eq.00000000-0000-4000-8000-000000000011`)), true);
assert.equal(rotaPermitida("GET", new URL(`${base}/rest/v1/channel_connections?select=token_secret_ref`)), false);

let seq = 0;
async function pedido({ mission = "m1", action = "A_AUTH_USER", jti = `jti-${++seq}`,
    method = "GET", path = "/auth/v1/user", body = "", config = CFG_DIGEST,
    caller = "custodian-caller-1", auth = `Bearer ${jwtA}`, extraHeaders = {} } = {}) {
  const agora = Math.floor(Date.now() / 1000);
  const payload = { v: 1, authorization_id: `auth-${mission}`, mission_id: mission, action,
    identity: "A", method, path,
    request_digest: await requestDigest({ method, path, identity: "A", action, bodyText: body }),
    config_digest: config,
    plan_digest: await planDigest({ authorization_id: `auth-${mission}`, mission_id: mission,
      config_digest: config, revision_sha: SHA, actions: [action] }),
    revision_sha: SHA, aud: GATEWAY_URL, jti, iat: agora, exp: agora + 600 };
  const callerPayload = { caller_id: caller, authorization_id: `auth-${mission}`, mission_id: mission, action, jti };
  return new Request(`${base}${path}`, { method, body: body || undefined, headers: {
    apikey: "sb_publishable_teste", ...(auth ? { authorization: auth } : {}),
    "x-agencia-intention": b64urlJson(payload),
    "x-agencia-signature": await signEd25519(intentionAuth.priv, payload),
    "x-agencia-caller": caller,
    "x-agencia-caller-signature": await signEd25519(callerAuth.priv, callerPayload),
    ...extraHeaders } });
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
assert.equal([...backing.claims.values()].find((x) => x.mission_id === "m-redirect").state, "uncertain");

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

// binding: config divergente / sessao ausente / caller errado / header proibido -> 401 sem upstream
chamado = null;
r = await handle(await pedido({ mission: "m-cfg", config: "d".repeat(64) }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-semsessao", auth: null }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-caller", caller: "outro" }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-header", extraHeaders: { "x-malicioso": "1" } }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
console.log("binding config/sessao/caller/header OK");

// falha de transicao apos upstream: nunca sucesso; uncertain + envelope preservado
{
  const backing2 = { claims: new Map(), authorizations: new Map() };
  const ns = mockNamespace(AntiReplayDO, backing2, { RECONCILE_PUBLIC_KEY_JWK: reconcileAuth.pub });
  const origGet = ns.get;
  let transicoes = 0;
  ns.get = () => { const stub = origGet(); return { fetch: async (url, init) => {
    if (String(url).endsWith("/transition") && ++transicoes === 1)
      return Response.json({ updated: false }, { status: 409 }); // commit falha
    return stub.fetch(url, init); } }; };
  const env2 = { ...env, ANTI_REPLAY: ns };
  r = await handle(await pedido({ mission: "m-transicao-falha" }), env2, fake);
  assert.equal(r.status, 502);
  const row = [...backing2.claims.values()][0];
  assert.equal(row.state, "uncertain");
  assert.ok(row.receipt_envelope && row.receipt_signature);
  assert.ok(r.headers.get("x-agencia-receipt"));
  console.log("falha transicao -> uncertain persistido OK");
}
// consumed orfao: reconcile exige evidencia assinada, nao libera retry
{
  const stub = env.ANTI_REPLAY.get("x");
  await stub.fetch("https://anti-replay.internal/claim", { method: "POST", body: JSON.stringify({
    authorization_id: "auth-orfao", mission_id: "m-orfao", action: "A_AUTH_USER", jti: "jti-orfao",
    exp: Math.floor(Date.now() / 1000) + 600, plan_digest: "e".repeat(64),
    config_digest: CFG_DIGEST, revision_sha: SHA }) });
  const semAssinatura = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-orfao", mission_id: "m-orfao",
      action: "A_AUTH_USER", provider_correlation: "so-string" }) });
  assert.equal(semAssinatura.status, 400);
  const ev = { authorization_id: "auth-orfao", mission_id: "m-orfao", action: "A_AUTH_USER",
    provider_correlation: "provider-log-orfao", observed_state: "no_effect_observed",
    ts: Math.floor(Date.now() / 1000) };
  const comEvidencia = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-orfao", mission_id: "m-orfao",
      action: "A_AUTH_USER", evidence_signed: ev,
      evidence_signature: await signEd25519(reconcileAuth.priv, ev) }) });
  assert.equal(comEvidencia.status, 200);
  console.log("consumed orfao reconcile assinado OK");
}
console.log("cloudflare worker candidato: verificacoes OK (upstream ficticio)");
