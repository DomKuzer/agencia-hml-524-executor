import assert from "node:assert";
import { runMission, expectedDescriptors, EXPECTED_ACTIONS } from "../orchestrator.mjs";
import { handle, AntiReplayDO } from "../cloudflare/worker.js";
import { GATEWAY_URL, canonicalJson, configDigest, planDigest, requestDigest, sha256Hex, signEd25519 } from "../authority.mjs";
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
const RUN = "run-1", SANDBOX = "sbx-teste", EXEC = "exec-teste";
async function issueIntentions({ mission = "missao-1", authorization = "auth-1",
    signer = intentionAuth.priv, expOffset = 600, revision = SHA, run = RUN } = {}) {
  const agora = Math.floor(Date.now() / 1000);
  const out = [];
  const descriptors = expectedDescriptors(cfg);
  for (const [idx, [action, identity, method, path, body]] of ACTIONS.entries()) {
    const payload = { v: 1, authorization_id: authorization, mission_id: mission,
      run_id: run, sandbox_id: SANDBOX, exec_id: EXEC, sequence_index: idx, action,
      identity, method, path,
      request_digest: await requestDigest({ method, path, identity, action, bodyText: body }),
      config_digest: cfgDigest,
      plan_digest: await planDigest({ authorization_id: authorization, mission_id: mission,
        run_id: run, sandbox_id: SANDBOX, exec_id: EXEC,
        config_digest: cfgDigest, revision_sha: revision, actions: ACTIONS.map((a) => a[0]), descriptors }),
      revision_sha: revision, aud: GATEWAY_URL,
      jti: `jti-${++jtiSeq}`, iat: agora, exp: agora + expOffset };
    out.push({ payload, signature: await signEd25519(signer, payload) });
  }
  return out;
}

// Upstream HML ficticio fiel ao contrato canonico.
function makeUpstream({ crossCount = 0, failLoginNetwork = false, unexpectedRefresh = false, authUserDenied = false, loseLoginResponse = false } = {}) {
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
      if (loseLoginResponse) throw Error("synthetic lost response after session created");
      return Response.json({ access_token: access, refresh_token: refresh,
        user: { id: user.userId, email: user.email } });
    }
    if (u.pathname === "/auth/v1/token" && u.searchParams.get("grant_type") === "refresh_token") {
      const body = JSON.parse(typeof init.body === "string" ? init.body : new TextDecoder().decode(init.body));
      const s = [...sessions.values()].find((x) => x.refresh === body.refresh_token);
      if(unexpectedRefresh)return Response.json({access_token:"fictional-new-token",refresh_token:"fictional-new-refresh"});
      if (!s || !s.open) return Response.json({ error_code: "refresh_token_not_found" }, { status: 400 });
      return Response.json({ access_token: "novo" });
    }
    if (u.pathname === "/auth/v1/user")
      return sess && !authUserDenied ? Response.json({ id: sess.user.userId, email: sess.user.email })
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
function makeGateway(upstream, backing = {}) {
  const gwEnv = { INTENTION_PUBLIC_KEY_JWK: intentionAuth.pub,
    RECEIPT_SIGNING_KEY_JWK: receiptAuth.priv, CC524_REVISION_SHA: SHA,
    CC524_TRUSTED_CONFIG_DIGEST: cfgDigest, CC524_PUBLISHABLE_KEY: env.KCHAT_NEXT_HML_PUBLISHABLE_KEY,
    CALLER_PUBLIC_KEY_JWK: callerAuth.pub, CC524_CALLER_ID: "custodian-caller-1",
    CC524_SANDBOX_ID: "sbx-teste", CC524_EXEC_ID: "exec-teste",
    CC524_USER_A_ID: A.userId, CC524_USER_B_ID: B.userId, RECONCILE_PUBLIC_KEY_JWK:reconcileAuth.pub };
  gwEnv.ANTI_REPLAY = mockNamespace(AntiReplayDO, backing,
    { RECONCILE_PUBLIC_KEY_JWK: reconcileAuth.pub, CC524_USER_A_ID:A.userId, CC524_USER_B_ID:B.userId });
  return { backing, gwEnv,
    fetch: (url, init) => handle(new Request(url, init), gwEnv, upstream.fetch) };
}
async function issueReservation(intentions, { signer = intentionAuth.priv } = {}) {
  const p0 = intentions[0].payload; const agora = Math.floor(Date.now() / 1000);
  const payload = { v: 1, authorization_id: p0.authorization_id, mission_id: p0.mission_id,
    run_id: p0.run_id, sandbox_id: p0.sandbox_id, exec_id: p0.exec_id,
    plan_digest: p0.plan_digest, config_digest: cfgDigest, revision_sha: p0.revision_sha,
    actions: EXPECTED_ACTIONS,
    descriptors_digest: await sha256Hex(canonicalJson(expectedDescriptors(cfg))),
    aud: GATEWAY_URL, iat: agora, exp: agora + 600 };
  return { payload, signature: await signEd25519(signer, payload) };
}
const run = async (intentions, gatewayFetch, extraEnv = {}) => runMission({
  env: { ...env, ...extraEnv }, intentions,
  reservation: intentions.length ? await issueReservation(intentions) : undefined,
  receiptPublicKeyJwk: receiptAuth.pub,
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
    /MISSION_RESERVATION_BLOCKED/);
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
  const ev = { authorization_id: "auth-1", mission_id: "m-incerto", run_id: RUN,
    sandbox_id: SANDBOX, exec_id: EXEC, action: "A_PASSWORD_LOGIN",
    jti:row.jti,intention_digest:row.intention_digest,
    provider_correlation: "provider-log-123", observed_state: "session_not_created",
    effect_at:row.created_at, observed_at:Math.floor(Date.now()/1000),
    session_resolution:{identity:"A",user_id:A.userId,session_id:null,
      scope:"all_sessions_related_to_fixture_run",observed_state:"session_not_created"} };
  const comCorr = await stub.fetch("https://anti-replay.internal/reconcile", { method: "POST",
    body: JSON.stringify({ authorization_id: "auth-1", mission_id: "m-incerto",
      action: "A_PASSWORD_LOGIN", evidence_signed: ev,
      evidence_signature: await signEd25519(reconcileAuth.priv, ev) }) });
  assert.equal(comCorr.status, 200);
  assert.equal(gw.backing.claims.get(row.claim_key).state, "reconciled");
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
  assert.equal([...gw.backing.sessions.values()].filter(s=>s.state!=="closed").length,0);
  assert.equal([...gw.backing.claims.values()].filter(c=>c.action.endsWith("_CLEANUP_LOGOUT")&&c.state==="completed").length,2);
  console.log("fixture cruzada + cleanup A/B OK");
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
// 9. Segundo run da mesma missao com NOVA autorizacao/run: reserva bloqueia
//    antes de qualquer efeito, mesmo apos missao concluida.
{
  const upstream = makeUpstream(); const gw = makeGateway(upstream);
  await run(await issueIntentions({ mission: "m-exclusiva" }), gw.fetch);
  const callsAntes = upstream.calls.length;
  await assert.rejects(run(await issueIntentions({ mission: "m-exclusiva",
    authorization: "auth-nova", run: "run-2" }), gw.fetch), /MISSION_RESERVATION_BLOCKED/);
  assert.equal(upstream.calls.length, callsAntes);
  console.log("reserva exclusiva segundo run bloqueado OK");
}
// 10. Timeout/cache preservados no gatewayFetch; recibo com sandbox/exec/run.
{
  const upstream = makeUpstream(); const gw = makeGateway(upstream);
  const vistos = [];
  const fetchEspiao = (url, init) => { vistos.push(init); return gw.fetch(url, init); };
  const out = await run(await issueIntentions({ mission: "m-timeout-cache" }), fetchEspiao);
  assert.ok(vistos.every((i) => i.cache === "no-store" && i.signal));
  assert.ok(out.receipts.every((r) => r.receipt.sandbox_id === SANDBOX
    && r.receipt.exec_id === EXEC && r.receipt.run_id === RUN && r.receipt.ts));
  console.log("timeout/cache + sandbox/exec recibo OK");
}
console.log("orchestrator: regressoes OK");
// 11. Server: header textual nao autentica; invocacao assinada vinculada sim.
{
  const { makeHandler } = await import("../server.mjs");
  const invocationAuth = await keypair();
  const upstream = makeUpstream(); const gw = makeGateway(upstream);
  const intentions = await issueIntentions({ mission: "m-server" });
  const reservation = await issueReservation(intentions);
  const serverEnv = { ...env, CC524_CALLER_ID: "custodian-caller-1",
    INVOCATION_PUBLIC_KEY_JWK: invocationAuth.pub,
    RECEIPT_PUBLIC_KEY_JWK: receiptAuth.pub, INTENTION_PUBLIC_KEY_JWK: intentionAuth.pub,
    CALLER_SIGNING_KEY_JWK: callerAuth.priv };
  const handler = makeHandler({ env: serverEnv, gatewayFetch: gw.fetch });
  const chamar = async (bodyObj, headers = {}) => {
    let status = null, texto = "";
    const req = { method: "POST", url: "/run-mission", headers,
      [Symbol.asyncIterator]: async function* () { yield JSON.stringify(bodyObj); } };
    const res = { writeHead: (s) => { status = s; }, end: (t) => { texto = t; } };
    await handler(req, res);
    return { status, dados: JSON.parse(texto) };
  };
  const semAssinatura = await chamar({ intentions, reservation,
    invocation: { payload: {}, signature: "x" } }, { "x-agencia-caller": "custodian-caller-1" });
  assert.equal(semAssinatura.status, 403);
  assert.equal(upstream.calls.length, 0);
  const agora = Math.floor(Date.now() / 1000);
  const invPayload = { caller_id: "custodian-caller-1", authorization_id: "auth-1",
    mission_id: "m-server", run_id: RUN, sandbox_id: SANDBOX, exec_id: EXEC,
    intentions_digest: await sha256Hex(canonicalJson({ intentions, reservation })),
    iat: agora, exp: agora + 600 };
  const comAssinatura = await chamar({ intentions, reservation,
    invocation: { payload: invPayload,
      signature: await signEd25519(invocationAuth.priv, invPayload) } });
  assert.equal(comAssinatura.status, 200);
  assert.equal(comAssinatura.dados.sandbox_id, SANDBOX);
  console.log("server invocacao assinada OK");
}

// Directed regressions for final residual. Fixtures only.
{
 const up=makeUpstream(), gw=makeGateway(up), intentions=await issueIntentions({mission:"same-invocation"});
 const results=await Promise.allSettled([run(intentions,gw.fetch),run(intentions,gw.fetch)]);
 assert.equal(results.filter(x=>x.status==="fulfilled").length,1);
 assert.equal(up.calls.length,19);
 assert.equal(gw.backing.reservations.get("same-invocation").terminal,"completed");
 console.log("same signed reservation: exactly one execution");
}
{
 const gw=makeGateway(makeUpstream({unexpectedRefresh:true}));
 let err;try{await run(await issueIntentions({mission:"refresh-accepted"}),gw.fetch)}catch(e){err=e;}
 assert.ok(err);
 const row=[...gw.backing.claims.values()].find(r=>r.action==="A_REFRESH_AFTER_LOCAL_LOGOUT");
 assert.equal(row.state,"uncertain");
 assert.equal([...gw.backing.sessions.values()].find(s=>s.identity==="A").state,"uncertain");
 assert.equal([...gw.backing.sessions.values()].find(s=>s.identity==="B").state,"closed");
 assert.equal(gw.backing.reservations.get("refresh-accepted").blocked,1);
 assert.ok(!JSON.stringify(err.receipts).includes("fictional-new-token"));
 console.log("body-only unexpected refresh: blocked and receipt preserved");
}
{
 const gw=makeGateway(makeUpstream());
 const ns=gw.gwEnv.ANTI_REPLAY, orig=ns.get;
 ns.get=()=>{const stub=orig();return {fetch:async(url,init)=>{
   if(String(url).endsWith("/transition")){await stub.fetch(url,init);return new Response(null,{status:503});}
   if(String(url).endsWith("/state"))return new Response(null,{status:503});
   return stub.fetch(url,init);
 }}};
 let err;try{await run(await issueIntentions({mission:"lost-confirm"}),gw.fetch)}catch(e){err=e;}
 assert.ok(err?.receipts?.some(r=>r.original&&r.failure?.proof.persistence==="indeterminate"));
 assert.ok(gw.backing.claims.size===1);
 console.log("lost confirmation and unavailable readback: both signed receipts preserved");
}

// Independent evidence read: wrong claim or signature never returns receipt.
{
 const gw=makeGateway(makeUpstream()),mission="read-evidence";
 await run(await issueIntentions({mission}),gw.fetch);
 const row=[...gw.backing.claims.values()][0],now=Math.floor(Date.now()/1000);
 const p={aud:GATEWAY_URL,operation:"/__agencia_evidence",authorization_id:row.authorization_id,mission_id:row.mission_id,
  action:row.action,run_id:row.run_id,sandbox_id:row.sandbox_id,exec_id:row.exec_id,jti:row.jti,intention_digest:row.intention_digest,iat:now,exp:now+60};
 const read=async(payload,signature)=>gw.fetch(GATEWAY_URL+"/__agencia_evidence",{method:"POST",body:JSON.stringify({payload,signature})});
 assert.equal((await read(p,"invalid")).status,401);
 const wrong={...p,jti:"wrong"};
 assert.equal((await read(wrong,await signEd25519(reconcileAuth.priv,wrong))).status,404);
 const good=await read(p,await signEd25519(reconcileAuth.priv,p));
 assert.equal(good.status,200);
 assert.equal((await good.json()).receipt_envelope,row.receipt_envelope);
 console.log("independent signed read is bound to exact claim");
}

// Final closure regressions (VKB 7620663327 / Cyber 7639076765).
// The provider evidence below is a signed fixture, not a real provider assertion.
async function closureEvidence(gw, row, sr, patch={}, now=Math.floor(Date.now()/1000)) {
 const ev={authorization_id:row.authorization_id,mission_id:row.mission_id,run_id:row.run_id,
  sandbox_id:row.sandbox_id,exec_id:row.exec_id,action:row.action,jti:row.jti,intention_digest:row.intention_digest,
  provider_correlation:"synthetic-provider-record",observed_state:sr?.observed_state??"unknown",
  effect_at:row.created_at,observed_at:now,session_resolution:sr,...patch};
 return gw.gwEnv.ANTI_REPLAY.get("test").fetch("https://anti-replay.internal/reconcile",{method:"POST",
  body:JSON.stringify({authorization_id:row.authorization_id,mission_id:row.mission_id,action:row.action,
    agora:now,evidence_signed:ev,evidence_signature:await signEd25519(reconcileAuth.priv,ev)})});
}
{
 const mission="closure-lost-login",up=makeUpstream({loseLoginResponse:true}),gw=makeGateway(up);
 await assert.rejects(run(await issueIntentions({mission}),gw.fetch));
 const row=[...gw.backing.claims.values()][0];
 const state=()=>gw.backing.reservations.get(mission);
 assert.equal(row.state,"uncertain"); assert.equal(gw.backing.sessions.size,0);
 assert.equal(state().terminal,"reconciliation_required");
 const sr={identity:"A",user_id:A.userId,session_id:null,scope:"all_sessions_related_to_fixture_run",
   observed_state:"all_related_sessions_closed"};
 assert.equal((await closureEvidence(gw,row,null)).status,400);
 assert.equal((await closureEvidence(gw,row,{...sr,observed_state:"unknown"})).status,400);
 assert.equal((await closureEvidence(gw,row,{...sr,user_id:B.userId})).status,409);
 assert.equal(state().terminal,"reconciliation_required");
 const now=row.exp+120;
 assert.equal((await closureEvidence(gw,row,sr,{effect_at:now},now)).status,400);
 assert.equal((await closureEvidence(gw,row,sr,{observed_at:now-90000},now)).status,400);
 assert.equal((await closureEvidence(gw,row,sr,{},now)).status,200);
 assert.equal(state().terminal,"failed_closed");assert.equal(state().blocked,1);
 const closed=gw.backing.claims.get(row.claim_key);assert.equal(closed.state,"reconciled");
 assert.equal(JSON.parse(closed.evidence).observed_at,now);assert.ok(closed.evidence_signature);
 assert.equal(closed.receipt_envelope,row.receipt_envelope);
 const calls=up.calls.length;
 await assert.rejects(run(await issueIntentions({mission,authorization:"new-auth",run:"new-run"}),gw.fetch));
 assert.equal(up.calls.length,calls);
 console.log("lost login: no local row is not closure; conclusive later proof closes without reactivation");
}
for(const legacy of [false,true]) {
 const mission="closure-auth-user-denied",up=makeUpstream({authUserDenied:true}),gw=makeGateway(up);
 await assert.rejects(run(await issueIntentions({mission}),gw.fetch));
 const row=[...gw.backing.claims.values()].find(r=>r.action==="A_AUTH_USER");
 const session=[...gw.backing.sessions.values()][0];
 assert.equal(row.state,"uncertain");assert.equal(session.state,"pending");
 assert.equal(gw.backing.reservations.get(mission).terminal,"reconciliation_required");
 assert.ok(!up.calls.some(c=>c.includes("/logout")));
 const sr={identity:"A",user_id:A.userId,session_id:session.session_id,
   scope:"all_sessions_related_to_fixture_run",observed_state:"all_related_sessions_closed"};
 assert.equal((await closureEvidence(gw,row,{...sr,session_id:null})).status,409);
 assert.equal((await closureEvidence(gw,row,{...sr,observed_state:"session_not_created"})).status,409);
 assert.equal(gw.backing.reservations.get(mission).terminal,"reconciliation_required");
 // Model previous candidate's completed-ineligible AUTH_USER as well.
 if(legacy)gw.backing.db.prepare("UPDATE mission_claims SET state='completed' WHERE claim_key=?").run(row.claim_key);
 assert.equal((await closureEvidence(gw,row,sr,{},row.exp+120)).status,200);
 assert.equal([...gw.backing.sessions.values()][0].state,"closed");
 assert.equal(gw.backing.reservations.get(mission).terminal,"failed_closed");
 assert.equal(gw.backing.reservations.get(mission).blocked,1);
 assert.ok(!up.calls.some(c=>c.includes("/logout")));
 console.log("AUTH_USER non-200: independent closure proof only; legacy="+legacy);
}

{
 // Model an orphaned consumed login without a local session row, using
 // historical synthetic timestamps so the public reconciliation path is tested.
 const mission="closure-consumed-orphan",up=makeUpstream({loseLoginResponse:true}),gw=makeGateway(up);
 await assert.rejects(run(await issueIntentions({mission}),gw.fetch));
 const db=gw.backing.db, original=[...gw.backing.claims.values()][0], now=Math.floor(Date.now()/1000);
 db.prepare("UPDATE mission_claims SET state='consumed',created_at=?,updated_at=?,exp=? WHERE claim_key=?")
   .run(now-1000,now-1000,now-100,original.claim_key);
 db.prepare("UPDATE mission_reservations SET expires_at=? WHERE mission_id=?").run(now-100,mission);
 const row=gw.backing.claims.get(original.claim_key);
 const sr={identity:"A",user_id:A.userId,session_id:null,scope:"all_sessions_related_to_fixture_run",
   observed_state:"all_related_sessions_closed"};
 assert.equal((await closureEvidence(gw,row,sr,{observed_at:row.exp},now)).status,400);
 const ev={authorization_id:row.authorization_id,mission_id:row.mission_id,run_id:row.run_id,
  sandbox_id:row.sandbox_id,exec_id:row.exec_id,action:row.action,jti:row.jti,intention_digest:row.intention_digest,
  provider_correlation:"synthetic-post-expiry-provider-record",observed_state:sr.observed_state,
  effect_at:row.created_at,observed_at:now,session_resolution:sr};
 const p={aud:GATEWAY_URL,operation:"/__agencia_reconcile",authorization_id:row.authorization_id,mission_id:row.mission_id,
  action:row.action,run_id:row.run_id,sandbox_id:row.sandbox_id,exec_id:row.exec_id,jti:row.jti,intention_digest:row.intention_digest,
  iat:now,exp:now+60,evidence:ev,evidence_signature:await signEd25519(reconcileAuth.priv,ev)};
 const reconcile=async(payload)=>gw.fetch(GATEWAY_URL+"/__agencia_reconcile",{method:"POST",
  body:JSON.stringify({payload,signature:await signEd25519(reconcileAuth.priv,payload)})});
 assert.equal((await reconcile({...p,evidence_signature:"invalid"})).status,400);
 assert.equal((await reconcile(p)).status,200);
 assert.equal(gw.backing.reservations.get(mission).terminal,"failed_closed");
 assert.equal((await reconcile(p)).status,409);
 const calls=up.calls.length;
 await assert.rejects(run(await issueIntentions({mission,authorization:"fresh-auth",run:"fresh-run"}),gw.fetch));
 assert.equal(up.calls.length,calls);
 console.log("orphan consumed login: early observation rejected; signed post-expiry gateway reconciliation succeeds once");
}
