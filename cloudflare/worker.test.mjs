import assert from "node:assert";
import { handle, rotaPermitida, AntiReplayDO } from "./worker.js";
import { GATEWAY_URL, b64urlJson, canonicalJson, parseB64urlJson, planDigest,
  requestDigest, sha256Hex, signEd25519 } from "../authority.mjs";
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
const backing = {};
const CFG_DIGEST = "c".repeat(64);
const USER_A = "00000000-0000-4000-8000-000000000001";
const USER_B = "00000000-0000-4000-8000-000000000002";
const SESSION_A = "00000000-0000-4000-8000-000000000099";
const jwtPayload = { sub: USER_A, session_id: SESSION_A, role: "authenticated",
  iss: "https://jdwddzodccebgaskzpnd.supabase.co/auth/v1",
  iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600 };
const jwtA = `h.${b64urlJson(jwtPayload)}.s`;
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
const RUN = "run-1", SANDBOX = "sbx-teste", EXEC = "exec-teste";
async function payloadFor({ mission, action, jti, method, path, body, config, sequence_index = 0,
    actions = [action], authorization = `auth-${mission}`, run = RUN }) {
  const agora = Math.floor(Date.now() / 1000);
  return { v: 1, authorization_id: authorization, mission_id: mission, run_id: run,
    sandbox_id: SANDBOX, exec_id: EXEC, sequence_index, action, identity: "A", method, path,
    request_digest: await requestDigest({ method, path, identity: "A", action, bodyText: body }),
    config_digest: config,
    plan_digest: await planDigest({ authorization_id: authorization, mission_id: mission,
      run_id: run, sandbox_id: SANDBOX, exec_id: EXEC, config_digest: config,
      revision_sha: SHA, actions }),
    revision_sha: SHA, aud: GATEWAY_URL, jti, iat: agora, exp: agora + 600 };
}
async function reservar({ mission, actions, config = CFG_DIGEST, authorization = `auth-${mission}`,
    run = RUN, envUso = env }) {
  const agora = Math.floor(Date.now() / 1000);
  const reservation = { v: 1, authorization_id: authorization, mission_id: mission, run_id: run,
    sandbox_id: SANDBOX, exec_id: EXEC,
    plan_digest: await planDigest({ authorization_id: authorization, mission_id: mission,
      run_id: run, sandbox_id: SANDBOX, exec_id: EXEC, config_digest: config,
      revision_sha: SHA, actions }),
    config_digest: config, revision_sha: SHA, actions,
    descriptors_digest: "d".repeat(64), aud: GATEWAY_URL, iat: agora, exp: agora + 600 };
  return handle(new Request(`${base}/__agencia_reserve`, { method: "POST",
    headers: { "content-type": "application/json", "x-agencia-caller": "custodian-caller-1",
      "x-agencia-caller-signature": await signEd25519(callerAuth.priv,
        { caller_id: "custodian-caller-1", reservation_digest: await sha256Hex(canonicalJson(reservation)) }),
      "cf-connecting-ip": "203.0.113.1", "accept-encoding": "gzip" },
    body: JSON.stringify({ reservation, signature: await signEd25519(intentionAuth.priv, reservation) }) }),
    envUso, async () => { throw new Error("reserve nao chama upstream"); });
}
async function pedido({ mission = "m1", action = "A_AUTH_USER", jti = `jti-${++seq}`,
    method = "GET", path = "/auth/v1/user", body = "", config = CFG_DIGEST,
    caller = "custodian-caller-1", auth = `Bearer ${jwtA}`, extraHeaders = {},
    sequence_index = 0, actions = [action], authorization, run = RUN } = {}) {
  const payload = await payloadFor({ mission, action, jti, method, path, body, config,
    sequence_index, actions, authorization: authorization ?? `auth-${mission}`, run });
  const callerPayload = { caller_id: caller, authorization_id: payload.authorization_id,
    mission_id: mission, run_id: run, sandbox_id: SANDBOX, exec_id: EXEC,
    sequence_index, action, jti };
  return new Request(`${base}${path}`, { method, body: body || undefined, headers: {
    apikey: "sb_publishable_teste", ...(auth ? { authorization: auth } : {}),
    ...(body ? { "content-type": "application/json" } : {}),
    ...(method === "HEAD" ? { prefer: "count=exact" } : {}),
    "x-agencia-intention": b64urlJson(payload),
    "x-agencia-signature": await signEd25519(intentionAuth.priv, payload),
    "x-agencia-caller": caller,
    "x-agencia-caller-signature": await signEd25519(callerAuth.priv, callerPayload),
    ...extraHeaders } });
}
let chamado = null;
const fake = async (url, init) => { chamado = { url, method: init.method, redirect: init.redirect,
  cache: init.cache, signal: Boolean(init.signal), headers: new Headers(init.headers) };
  return Response.json({ ok: true }); };

// sem intencao: 401, upstream nao chamado
let r = await handle(new Request(`${base}/auth/v1/user`), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);

// login registra vinculo de sessao (hashes) no dominio custodiante
{
  const body = JSON.stringify({ email: "cc524-session-fixture-a@hml.invalid", password: "x" });
  assert.equal((await reservar({ mission: "m-login", actions: ["A_PASSWORD_LOGIN"] })).status, 200);
  const fakeLogin = async () => Response.json({ access_token: jwtA, refresh_token: "refresh-a",
    user: { id: USER_A, email: "cc524-session-fixture-a@hml.invalid" } });
  r = await handle(await pedido({ mission: "m-login", action: "A_PASSWORD_LOGIN", method: "POST",
    path: "/auth/v1/token?grant_type=password", body, auth: null,
    extraHeaders: { "cf-connecting-ip": "203.0.113.1", "accept-encoding": "gzip",
      "user-agent": "cliente", "x-forwarded-for": "203.0.113.1" } }), env, fakeLogin);
  assert.equal(r.status, 200);
  assert.equal(backing.sessions.size, 1);
  const rec = parseB64urlJson(r.headers.get("x-agencia-receipt"));
  assert.equal(rec.sandbox_id, SANDBOX); assert.equal(rec.exec_id, EXEC); assert.equal(rec.run_id, RUN);
}

// intencao valida + headers de transporte Cloudflare descartados; upstream
// explicito, timeout e no-store preservados
assert.equal((await reservar({ mission: "m1", actions: ["A_AUTH_USER"] })).status, 200);
r = await handle(await pedido({ jti: "jti-teste-1",
  extraHeaders: { "cf-ray": "abc", "accept-encoding": "gzip", "user-agent": "cliente" } }), env, fake);
assert.equal(r.status, 200);
assert.equal(chamado.url, "https://jdwddzodccebgaskzpnd.supabase.co/auth/v1/user");
assert.equal(chamado.redirect, "manual"); assert.equal(chamado.cache, "no-store");
assert.equal(chamado.signal, true);
assert.equal(chamado.headers.has("x-agencia-intention"), false);
assert.equal(chamado.headers.has("cf-ray"), false);
assert.equal(chamado.headers.has("user-agent"), false);
assert.ok(r.headers.get("x-agencia-receipt")); assert.ok(r.headers.get("x-agencia-receipt-signature"));
console.log("transporte headers/timeout/cache OK");

// repeticao mesma autorizacao+missao+acao com JTI NOVO: 409, upstream nao chamado
chamado = null;
r = await handle(await pedido({ jti: "jti-diferente" }), env, fake);
assert.equal(r.status, 409); assert.equal(chamado, null);

// segundo run mesma missao, nova autorizacao: reserva bloqueada
r = await reservar({ mission: "m1", actions: ["A_AUTH_USER"], authorization: "auth-nova", run: "run-2" });
assert.equal(r.status, 409);
console.log("reserva exclusiva missao OK");

// fora de sequencia: segunda acao antes da primeira -> 409 sem upstream
assert.equal((await reservar({ mission: "m-seq", actions: ["A_AUTH_USER", "A_OWN_WITNESS"] })).status, 200);
chamado = null;
r = await handle(await pedido({ mission: "m-seq", action: "A_OWN_WITNESS", method: "HEAD",
  path: "/rest/v1/channel_connections?select=organization_id&organization_id=eq.00000000-0000-4000-8000-000000000011",
  sequence_index: 1, actions: ["A_AUTH_USER", "A_OWN_WITNESS"] }), env, fake);
assert.equal(r.status, 409); assert.equal(chamado, null);
console.log("sequencia canonica OK");

// redirect upstream: 502 + uncertain persistido
assert.equal((await reservar({ mission: "m-redirect", actions: ["A_AUTH_USER"] })).status, 200);
const fakeRedirect = async () => new Response(null, { status: 302, headers: { location: "https://example.com" } });
r = await handle(await pedido({ mission: "m-redirect" }), env, fakeRedirect);
assert.equal(r.status, 502);
assert.equal([...backing.claims.values()].find((x) => x.mission_id === "m-redirect").state, "uncertain");

// HEAD uncertain: recibo assina bytes vazios
assert.equal((await reservar({ mission: "m-head-incerto", actions: ["A_OWN_WITNESS"] })).status, 200);
r = await handle(await pedido({ mission: "m-head-incerto", action: "A_OWN_WITNESS", method: "HEAD",
  path: "/rest/v1/channel_connections?select=organization_id&organization_id=eq.00000000-0000-4000-8000-000000000011" }),
  env, async () => { throw new Error("rede caiu"); });
assert.equal(r.status, 502);
{
  const rec = parseB64urlJson(r.headers.get("x-agencia-receipt"));
  assert.equal(rec.classification, "EFFECT_UNCERTAIN");
  assert.equal(rec.body_sha256, await sha256Hex(new ArrayBuffer(0)));
  console.log("HEAD uncertain hash vazio OK");
}

// health sem upstream
r = await handle(new Request(`${base}/__agencia_health`), env, async () => { throw new Error("nao chamar"); });
assert.equal(r.status, 200);

// concorrencia: 20 pedidos mesma missao/acao -> exatamente 1 vence
assert.equal((await reservar({ mission: "m-concorrencia", actions: ["A_AUTH_USER"] })).status, 200);
const pedidos = await Promise.all(Array.from({ length: 20 }, () => pedido({ mission: "m-concorrencia" })));
const respostas = await Promise.all(pedidos.map((q) => handle(q, env, fake)));
assert.equal(respostas.filter((x) => x.status === 200).length, 1);
assert.equal(respostas.filter((x) => x.status === 409).length, 19);

// persistencia apos reinicio
const envReiniciado = { ...env, ANTI_REPLAY: mockNamespace(AntiReplayDO, backing) };
r = await handle(await pedido({ mission: "m-concorrencia" }), envReiniciado, fake);
assert.equal(r.status, 409);

// fail-closed sem binding / sem autoridade de recibo
chamado = null;
r = await handle(await pedido({ mission: "m-sem-do" }), { ...env, ANTI_REPLAY: undefined }, fake);
assert.equal(r.status, 503); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-sem-recibo" }), { ...env, RECEIPT_SIGNING_KEY_JWK: undefined }, fake);
assert.equal(r.status, 503); assert.equal(chamado, null);

// binding: config divergente / sessao nao vinculada / caller errado / header app proibido
chamado = null;
r = await handle(await pedido({ mission: "m-cfg", config: "d".repeat(64) }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-semsessao", auth: null }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
const jwtEstranho = `h.${b64urlJson({ ...jwtPayload, session_id: "00000000-0000-4000-8000-000000000098" })}.s`;
r = await handle(await pedido({ mission: "m-sessao-estranha", auth: `Bearer ${jwtEstranho}` }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-caller", caller: "outro" }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
r = await handle(await pedido({ mission: "m-header", extraHeaders: { "x-malicioso": "1" } }), env, fake);
assert.equal(r.status, 401); assert.equal(chamado, null);
console.log("binding config/sessao/caller/header OK");

// commit completed com resposta DO perdida: readback confirma, sucesso com recibo
{
  const backing2 = {};
  const ns = mockNamespace(AntiReplayDO, backing2, { RECONCILE_PUBLIC_KEY_JWK: reconcileAuth.pub });
  const env2 = { ...env, ANTI_REPLAY: ns };
  // sessao precisa existir neste backing: registra via login
  const body = JSON.stringify({ email: "cc524-session-fixture-a@hml.invalid", password: "x" });
  assert.equal((await reservar({ mission: "m-rb-login", actions: ["A_PASSWORD_LOGIN"], envUso: env2 })).status, 200);
  r = await handle(await pedido({ mission: "m-rb-login", action: "A_PASSWORD_LOGIN", method: "POST",
    path: "/auth/v1/token?grant_type=password", body, auth: null }), env2,
    async () => Response.json({ access_token: jwtA, refresh_token: "refresh-a",
      user: { id: USER_A, email: "cc524-session-fixture-a@hml.invalid" } }));
  assert.equal(r.status, 200);
  assert.equal((await reservar({ mission: "m-readback", actions: ["A_AUTH_USER"], envUso: env2 })).status, 200);
  const origGet = ns.get;
  let perdeu = false;
  ns.get = () => { const stub = origGet(); return { fetch: async (url, init) => {
    const resp = await stub.fetch(url, init);
    if (String(url).endsWith("/transition") && !perdeu) { perdeu = true;
      return Response.json({ error: "resposta perdida" }, { status: 503 }); }
    return resp; } }; };
  r = await handle(await pedido({ mission: "m-readback" }), env2, fake);
  assert.equal(r.status, 200); // commit confirmado por readback
  const row = [...backing2.claims.values()].find((x) => x.mission_id === "m-readback");
  assert.equal(row.state, "completed");
  assert.equal(row.receipt_envelope, r.headers.get("x-agencia-receipt"));
  console.log("commit completed resposta perdida readback OK");
}
// falha de transicao apos upstream: nunca sucesso; uncertain + envelope
{
  const backing3 = {};
  const ns = mockNamespace(AntiReplayDO, backing3, { RECONCILE_PUBLIC_KEY_JWK: reconcileAuth.pub });
  const env3 = { ...env, ANTI_REPLAY: ns };
  const body = JSON.stringify({ email: "cc524-session-fixture-a@hml.invalid", password: "x" });
  assert.equal((await reservar({ mission: "m-tf-login", actions: ["A_PASSWORD_LOGIN"], envUso: env3 })).status, 200);
  r = await handle(await pedido({ mission: "m-tf-login", action: "A_PASSWORD_LOGIN", method: "POST",
    path: "/auth/v1/token?grant_type=password", body, auth: null }), env3,
    async () => Response.json({ access_token: jwtA, refresh_token: "refresh-a",
      user: { id: USER_A, email: "cc524-session-fixture-a@hml.invalid" } }));
  assert.equal(r.status, 200);
  assert.equal((await reservar({ mission: "m-transicao-falha", actions: ["A_AUTH_USER"], envUso: env3 })).status, 200);
  const origGet = ns.get;
  let transicoes = 0;
  ns.get = () => { const stub = origGet(); return { fetch: async (url, init) => {
    if (String(url).endsWith("/transition") && ++transicoes === 1)
      return Response.json({ updated: false }, { status: 409 });
    return stub.fetch(url, init); } }; };
  r = await handle(await pedido({ mission: "m-transicao-falha" }), env3, fake);
  assert.equal(r.status, 502);
  const row = [...backing3.claims.values()].find((x) => x.mission_id === "m-transicao-falha");
  assert.equal(row.state, "uncertain");
  assert.ok(row.receipt_envelope && row.receipt_signature);
  assert.equal(r.headers.get("x-agencia-persistence"), "confirmed");
  console.log("falha transicao -> uncertain persistido OK");
}
// consumed orfao: reconcile exige evidencia assinada completa vinculada ao run
{
  assert.equal((await reservar({ mission: "m-orfao", actions: ["A_AUTH_USER"] })).status, 200);
  const stub = env.ANTI_REPLAY.get("x");
  const claimResp = await stub.fetch("https://anti-replay.internal/claim", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-m-orfao", mission_id: "m-orfao", run_id: RUN,
      sandbox_id: SANDBOX, exec_id: EXEC, sequence_index: 0, action: "A_AUTH_USER",
      jti: "jti-orfao", exp: Math.floor(Date.now() / 1000) + 600,
      plan_digest: await planDigest({ authorization_id: "auth-m-orfao", mission_id: "m-orfao",
        run_id: RUN, sandbox_id: SANDBOX, exec_id: EXEC, config_digest: CFG_DIGEST,
        revision_sha: SHA, actions: ["A_AUTH_USER"] }),
      config_digest: CFG_DIGEST, revision_sha: SHA }) });
  assert.equal(claimResp.status, 200);
  const semAssinatura = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-m-orfao", mission_id: "m-orfao",
      action: "A_AUTH_USER", provider_correlation: "so-string" }) });
  assert.equal(semAssinatura.status, 400);
  const ev = { authorization_id: "auth-m-orfao", mission_id: "m-orfao", run_id: RUN,
    sandbox_id: SANDBOX, exec_id: EXEC, action: "A_AUTH_USER",
    provider_correlation: "provider-log-orfao", observed_state: "no_effect_observed",
    ts: Math.floor(Date.now() / 1000) };
  const assinatura = await signEd25519(reconcileAuth.priv, ev);
  const comEvidencia = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-m-orfao", mission_id: "m-orfao",
      action: "A_AUTH_USER", evidence_signed: ev, evidence_signature: assinatura }) });
  assert.equal(comEvidencia.status, 200);
  const row = [...backing.claims.values()].find((x) => x.mission_id === "m-orfao");
  assert.equal(row.evidence, JSON.stringify(ev)); // completa, sem truncar
  assert.equal(row.evidence_signature, assinatura);
  console.log("consumed orfao reconcile assinado completo OK");
}
console.log("cloudflare worker candidato: verificacoes OK (upstream ficticio)");
