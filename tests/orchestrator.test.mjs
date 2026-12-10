import assert from "node:assert";
import { runMission } from "../orchestrator.mjs";
import { handle, AntiReplayDO } from "../cloudflare/worker.js";
import { GATEWAY_URL, configDigest, planDigest, requestDigest, signEd25519 } from "../authority.mjs";
import { validateConfig } from "../hosted-http-gate.canonical.mjs";
import { mockNamespace } from "./helpers.mjs";

const SHA = "a".repeat(40);
const UUID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const env = {
  KCHAT_NEXT_HML_URL: "https://jdwddzodccebgaskzpnd.supabase.co",
  KCHAT_NEXT_HML_PUBLISHABLE_KEY: "sb_publishable_teste",
  CC524_LIVE_APPROVAL: "APPROVED_HML_DISPOSABLE_LOCAL_LOGOUT",
  CC524_SESSION_POLICY: "MULTIPLE_SESSIONS_CONFIRMED",
  CC524_APPROVAL_COMMENT_ID: "111", CC524_POLICY_COMMENT_ID: "222",
  CC524_FIXTURE_BINDING_COMMENT_ID: "333",
  CC524_REVIEWED_SHA: SHA, GITHUB_SHA: SHA, CC524_EXECUTOR_DOMAIN: "custodian",
  CC524_HML_USER_A_EMAIL: "cc524-session-fixture-a@hml.invalid",
  CC524_HML_USER_A_PASSWORD: "senha-fixture-a", CC524_HML_USER_A_ID: UUID(1), CC524_HML_ORG_A: UUID(11),
  CC524_HML_USER_B_EMAIL: "cc524-session-fixture-b@hml.invalid",
  CC524_HML_USER_B_PASSWORD: "senha-fixture-b", CC524_HML_USER_B_ID: UUID(2), CC524_HML_ORG_B: UUID(22),
};
const cfg = validateConfig(env);
const cfgDigest = await configDigest(cfg);

// Autoridades distintas: intencao (externa) e recibo (gateway/custodiante).
async function keypair() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  return { pub: await crypto.subtle.exportKey("jwk", kp.publicKey),
           priv: await crypto.subtle.exportKey("jwk", kp.privateKey) };
}
const intentionAuth = await keypair();
const receiptAuth = await keypair();
const callerAuth = await keypair();
const reconcileAuth = await keypair();

// Sequencia canonica de acoes (metodo/path/identidade) do runGate.
const head = (table, params) => `/rest/v1/${table}?${new URLSearchParams(params)}`;
const member = (u, expected) => head("organization_members",
  { select: "organization_id", user_id: `eq.${u.userId}`, status: "eq.active",
    ...(expected ? { organization_id: `eq.${u.org}` } : {}) });
const chan = (org, select = "organization_id") =>
  head("channel_connections", { select, organization_id: `eq.${org}` });
const [A, B] = cfg.users;
const ACTIONS = [
  ["A_PASSWORD_LOGIN","A","POST","/auth/v1/token?grant_type=password",JSON.stringify({email:A.email,password:"x"})],
  ["A_AUTH_USER","A","GET","/auth/v1/user",""],
  ["A_ACTIVE_MEMBERSHIP","A","HEAD",member(A,false),""],
  ["A_EXPECTED_MEMBERSHIP","A","HEAD",member(A,true),""],
  ["B_PASSWORD_LOGIN","B","POST","/auth/v1/token?grant_type=password",JSON.stringify({email:B.email,password:"x"})],
  ["B_AUTH_USER","B","GET","/auth/v1/user",""],
  ["B_ACTIVE_MEMBERSHIP","B","HEAD",member(B,false),""],
  ["B_EXPECTED_MEMBERSHIP","B","HEAD",member(B,true),""],
  ["A_OWN_WITNESS","A","HEAD",chan(A.org),""],
  ["B_OWN_WITNESS","B","HEAD",chan(B.org),""],
  ["A_CROSS_B","A","HEAD",chan(B.org),""],
  ["A_RESTRICTED_COLUMN","A","HEAD",chan(A.org,"token_secret_ref"),""],
  ["B_CROSS_A","B","HEAD",chan(A.org),""],
  ["B_RESTRICTED_COLUMN","B","HEAD",chan(B.org,"token_secret_ref"),""],
  ["A_LOCAL_LOGOUT","A","POST","/auth/v1/logout?scope=local",""],
  ["A_REFRESH_AFTER_LOCAL_LOGOUT","A","POST","/auth/v1/token?grant_type=refresh_token",JSON.stringify({refresh_token:"x"})],
  ["A_ACCESS_AFTER_LOCAL_LOGOUT","A","HEAD",chan(A.org),""],
  ["B_DISPOSABLE_UNAFFECTED","B","HEAD",chan(B.org),""],
  ["B_LOCAL_LOGOUT","B","POST","/auth/v1/logout?scope=local",""],
  ["A_CLEANUP_LOGOUT","A","POST","/auth/v1/logout?scope=local",""],
  ["B_CLEANUP_LOGOUT","B","POST","/auth/v1/logout?scope=local",""],
];
let jtiSeq = 0;
async function issueIntentions({ mission = "missao-1", authorization = "auth-1",
    signer = intentionAuth.priv, expOffset = 600, revision = SHA } = {}) {
  const agora = Math.floor(Date.now() / 1000);
  const out = [];
  for (const [action, identity, method, path, body] of ACTIONS) {
    const payload = { v: 1, authorization_id: authorization, mission_id: mission, action,
      identity, method, path,
      request_digest: await requestDigest({ method, path, identity, action, bodyText: body }),
      config_digest: cfgDigest,
      plan_digest: await planDigest({ authorization_id: authorization, mission_id: mission,
        config_digest: cfgDigest, revision_sha: revision, actions: ACTIONS.map((a) => a[0]) }),
      revision_sha: revision, aud: GATEWAY_URL,
      jti: `jti-${++jtiSeq}`, iat: agora, exp: agora + expOffset };
    out.push({ payload, signature: await signEd25519(signer, payload) });
  }
  return out;
}

// Upstream HML ficticio fiel ao contrato canonico.
function makeUpstream({ crossCount = 0, failLoginNetwork = false } = {}) {
  const sessions = new Map(); let seq = 0; const calls = [];
  const jwt = (u) => {
    const now = Math.floor(Date.now() / 1000);
    const payload = { sub: u.userId, session_id: UUID(100 + (++seq)), role: "authenticated",
      iss: "https://jdwddzodccebgaskzpnd.supabase.co/auth/v1", iat: now, exp: now + 3600 };
    return `h.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.s`;
  };
  return { calls, fetch: async (url, init) => {
    const u = new URL(url); calls.push(`${init.method} ${u.pathname}${u.search}`);
    const bearer = (init.headers.authorization || new Headers(init.headers).get("authorization") || "")
      .replace(/^Bearer /, "");
    const sess = sessions.get(bearer);
    if (u.pathname === "/auth/v1/token" && u.searchParams.get("grant_type") === "password") {
      if (failLoginNetwork) throw new Error("rede caiu");
      const body = JSON.parse(typeof init.body === "string" ? init.body : new TextDecoder().decode(init.body));
      const user = cfg.users.find((x) => x.email === body.email);
      if (!user || body.password !== user.password) return Response.json({ error: "invalid" }, { status: 400 });
      const access = jwt(user), refresh = `refresh-${user.label}-${seq}`;
      sessions.set(access, { user, refresh, open: true });
      return Response.json({ access_token: access, refresh_token: refresh,
        user: { id: user.userId, email: user.email } });
    }
    if (u.pathname === "/auth/v1/token" && u.searchParams.get("grant_type") === "refresh_token") {
      const body = JSON.parse(typeof init.body === "string" ? init.body : new TextDecoder().decode(init.body));
      const s = [...sessions.values()].find((x) => x.refresh === body.refresh_token);
      if (!s || !s.open) return Response.json({ error_code: "refresh_token_not_found" }, { status: 400 });
      return Response.json({ access_token: "novo" });
    }
    if (u.pathname === "/auth/v1/user")
      return sess ? Response.json({ id: sess.user.userId, email: sess.user.email })
                  : Response.json({}, { status: 401 });
    if (u.pathname === "/auth/v1/logout") {
      if (sess) sess.open = false;
      return new Response(null, { status: 204 });
    }
    if (init.method === "HEAD" && u.pathname === "/rest/v1/organization_members") {
      const uid = (u.searchParams.get("user_id") || "").replace(/^eq\./, "");
      const org = (u.searchParams.get("organization_id") || "").replace(/^eq\./, "");
      const n = sess && uid === sess.user.userId && (!org || org === sess.user.org) ? 1 : 0;
      return new Response(null, { status: 200, headers: { "content-range": `*/${n}` } });
    }
    if (init.method === "HEAD" && u.pathname === "/rest/v1/channel_connections") {
      if (u.searchParams.get("select") === "token_secret_ref")
        return new Response(null, { status: 403, headers: { "content-range": "*/0" } });
      const org = (u.searchParams.get("organization_id") || "").replace(/^eq\./, "");
      const own = sess && org === sess.user.org;
      const n = own ? (sess.open ? 2 : 0) : crossCount;
      return new Response(null, { status: 200, headers: { "content-range": `*/${n}` } });
    }
    return Response.json({}, { status: 404 });
  } };
}
function makeGateway(upstream, backing = { claims: new Map(), authorizations: new Map() }) {
  const gwEnv = { INTENTION_PUBLIC_KEY_JWK: intentionAuth.pub,
    RECEIPT_SIGNING_KEY_JWK: receiptAuth.priv, CC524_REVISION_SHA: SHA,
    CC524_TRUSTED_CONFIG_DIGEST: cfgDigest, CC524_PUBLISHABLE_KEY: env.KCHAT_NEXT_HML_PUBLISHABLE_KEY,
    CALLER_PUBLIC_KEY_JWK: callerAuth.pub, CC524_CALLER_ID: "custodian-caller-1",
    CC524_SANDBOX_ID: "sbx-teste", CC524_EXEC_ID: "exec-teste",
    CC524_USER_A_ID: A.userId, CC524_USER_B_ID: B.userId };
  gwEnv.ANTI_REPLAY = mockNamespace(AntiReplayDO, backing,
    { RECONCILE_PUBLIC_KEY_JWK: reconcileAuth.pub });
  return { backing, gwEnv,
    fetch: (url, init) => handle(new Request(url, init), gwEnv, upstream.fetch) };
}
const run = (intentions, gatewayFetch, extraEnv = {}) => runMission({
  env: { ...env, ...extraEnv }, intentions, receiptPublicKeyJwk: receiptAuth.pub,
  intentionPublicKeyJwk: intentionAuth.pub, callerId: "custodian-caller-1",
  callerSigningKeyJwk: callerAuth.priv, gatewayFetch });

// 1. Equivalencia completa A/B distinto via runGate canonico + gateway + recibos.
{
  const upstream = makeUpstream(); const gw = makeGateway(upstream);
  const out = await run(await issueIntentions(), gw.fetch);
  assert.ok(out.records.some((r) => r.case === "HOSTED_GATE_OBSERVATIONS"));
  assert.equal(out.receipts.length, 19);
  assert.ok(out.receipts.every((r) => r.receipt.classification !== "EFFECT_UNCERTAIN" && r.signature && r.envelope_b64));
  assert.deepEqual(out.unused_intentions.sort(), ["A_CLEANUP_LOGOUT", "B_CLEANUP_LOGOUT"]);
  const refresh = out.receipts.find((r) => r.receipt.action === "A_REFRESH_AFTER_LOCAL_LOGOUT").receipt;
  assert.equal(refresh.classification, "HTTP_NEGATIVE_OBSERVED");
  assert.equal(refresh.status, 400);
  console.log("equivalencia completa OK", out.records.length, "registros");
}
// 2. Repeticao da missao com JTIs novos: DO bloqueia por autorizacao+missao+acao.
{
  const upstream = makeUpstream(); const gw = makeGateway(upstream);
  await run(await issueIntentions({ mission: "missao-repete" }), gw.fetch);
  const callsAntes = upstream.calls.length;
  await assert.rejects(run(await issueIntentions({ mission: "missao-repete" }), gw.fetch),
    /EFFECT_UNCERTAIN_A_PASSWORD_LOGIN|RECEIPT|LOGIN/);
  assert.equal(upstream.calls.length, callsAntes); // upstream nao chamado na repeticao
  console.log("repeticao missao JTI novo bloqueada OK");
}
// 3. Autorizacao invalida: assinatura de outra chave / expirada / revisao divergente.
{
  const outra = await keypair(); const gw = makeGateway(makeUpstream());
  await assert.rejects(run(await issueIntentions({ mission: "m-sig", signer: outra.priv }), gw.fetch));
  await assert.rejects(run(await issueIntentions({ mission: "m-exp", expOffset: -10 }), gw.fetch),
    /INTENTION_INTENCAO_JANELA/);
  await assert.rejects(run(await issueIntentions({ mission: "m-rev", revision: "b".repeat(40) }), gw.fetch),
    /INTENTION_REVISION_DENIED/);
  console.log("autorizacao invalida OK");
}
// 4. Recibo ausente/invalido = falha.
{
  const gw = makeGateway(makeUpstream());
  const semRecibo = async (url, init) => { const r = await gw.fetch(url, init);
    const h = new Headers(r.headers); h.delete("x-agencia-receipt"); h.delete("x-agencia-receipt-signature");
    return new Response(await r.arrayBuffer(), { status: r.status, headers: h }); };
  await assert.rejects(run(await issueIntentions({ mission: "m-sem-recibo" }), semRecibo),
    /LOGIN_RECONCILIATION_REQUIRED/);
  const gw2 = makeGateway(makeUpstream());
  const reciboAdulterado = async (url, init) => { const r = await gw2.fetch(url, init);
    const h = new Headers(r.headers); h.set("x-agencia-receipt-signature", Buffer.from("x".repeat(64)).toString("base64url"));
    return new Response(await r.arrayBuffer(), { status: r.status, headers: h }); };
  await assert.rejects(run(await issueIntentions({ mission: "m-recibo-invalido" }), reciboAdulterado),
    /LOGIN_RECONCILIATION_REQUIRED/);
  console.log("recibo ausente/invalido OK");
}
// 5. Efeito incerto persistido: rede cai no login -> estado uncertain no DO,
//    retry bloqueado, reconciliacao exige correlacao do provedor.
{
  const upstream = makeUpstream({ failLoginNetwork: true }); const gw = makeGateway(upstream);
  await assert.rejects(run(await issueIntentions({ mission: "m-incerto" }), gw.fetch),
    /EFFECT_UNCERTAIN_A_PASSWORD_LOGIN|LOGIN_RECONCILIATION/);
  const row = [...gw.backing.claims.values()].find((r) => r.mission_id === "m-incerto");
  assert.ok(row.receipt_envelope && row.receipt_signature); // envelope persistido no DO
  assert.equal(row.state, "uncertain");
  const stub = gw.gwEnv.ANTI_REPLAY.get("x");
  const semCorr = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-1", mission_id: "m-incerto", action: "A_PASSWORD_LOGIN" }) });
  assert.equal(semCorr.status, 400);
  const ev = { authorization_id: "auth-1", mission_id: "m-incerto", action: "A_PASSWORD_LOGIN",
    provider_correlation: "provider-log-123", observed_state: "session_not_created",
    ts: Math.floor(Date.now() / 1000) };
  const comCorr = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-1", mission_id: "m-incerto",
      action: "A_PASSWORD_LOGIN", evidence_signed: ev,
      evidence_signature: await signEd25519(reconcileAuth.priv, ev) }) });
  assert.equal(comCorr.status, 200);
  assert.equal(row.state, "reconciled");
  // mesmo reconciliado, retry da missao continua bloqueado (sem retry cego)
  const upstream2 = makeUpstream(); const gw2 = makeGateway(upstream2, gw.backing);
  await assert.rejects(run(await issueIntentions({ mission: "m-incerto" }), gw2.fetch));
  assert.equal(upstream2.calls.length, 0);
  console.log("efeito incerto persistido + reconciliacao OK");
}
// 6. Fixture cruzada: cross count != 0 quebra o gate canonico.
{
  const gw = makeGateway(makeUpstream({ crossCount: 1 }));
  await assert.rejects(run(await issueIntentions({ mission: "m-cruzada" }), gw.fetch),
    /CROSS_TENANT_DENIAL_NOT_PROVEN/);
  console.log("fixture cruzada OK");
}
// 7. Fora do dominio custodiante / sem intencoes: fail-closed.
{
  const gw = makeGateway(makeUpstream());
  await assert.rejects(run(await issueIntentions({ mission: "m-dominio" }), gw.fetch,
    { CC524_EXECUTOR_DOMAIN: "render" }), /CUSTODIAN_DOMAIN_REQUIRED/);
  await assert.rejects(run([], gw.fetch), /INTENTIONS_REQUIRED/);
  console.log("dominio custodiante OK");
}
// 8. Falha parcial exporta recibos completos assinados ja emitidos.
{
  const gw = makeGateway(makeUpstream({ crossCount: 1 }));
  let erro = null;
  try { await run(await issueIntentions({ mission: "m-parcial" }), gw.fetch); } catch (e) { erro = e; }
  assert.ok(erro && Array.isArray(erro.receipts) && erro.receipts.length > 0);
  assert.ok(erro.receipts.every((r) => r.receipt && r.signature && r.envelope_b64));
  assert.ok([...gw.backing.claims.values()].every((r) => !r.receipt_envelope || r.receipt_signature));
  console.log("recibos parciais em falha OK", erro.receipts.length);
}
console.log("orchestrator: regressoes OK");
