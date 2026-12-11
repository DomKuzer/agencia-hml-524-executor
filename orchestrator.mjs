// Orquestrador custodiante #524: reutiliza DIRETAMENTE runGate/validateConfig do
// runner canonico pinado (hosted-http-gate.canonical.mjs, blob 93bc6104, commit
// 0f6a37dc) com adaptador fechado minimo. Nao reconstroi o gate.
// Intencoes sao emitidas por autoridade externa separada e entregues prontas;
// este processo nao assina intencao, nao gera JTI e nao emite recibo proprio.
import { BASE, runGate, validateConfig } from "./hosted-http-gate.canonical.mjs";
import { GATEWAY_URL, b64urlJson, canonicalJson, configDigest, parseB64urlJson, planDigest,
  requestDigest, sha256Hex, signEd25519, validateIntentionSchema, validateReceiptSchema,
  validateReservationSchema, verifyEd25519, eligibleOutcome } from "./authority.mjs";

export { BASE, validateConfig };

// Deriva a acao canonica da requisicao (estado minimo do adaptador).
function makeActionDeriver(cfg) {
  const byUserId = new Map(cfg.users.map((u) => [u.userId, u.label]));
  const byOrg = new Map(cfg.users.map((u) => [u.org, u.label]));
  const tokenLabel = new Map(); const refreshLabel = new Map();
  const flags = { aLoggedOut: false, aRefreshed: false, loggedOut: new Set() };
  return {
    learn(label, data) {
      if (data?.access_token) tokenLabel.set(data.access_token, label);
      if (data?.refresh_token) refreshLabel.set(data.refresh_token, label);
    },
    derive(url, init) {
      const method = init.method || "GET";
      const path = url.pathname + url.search;
      const bearer = (init.headers?.authorization || "").replace(/^Bearer /, "");
      const labelFromToken = tokenLabel.get(bearer);
      if (path === "/auth/v1/token?grant_type=password") {
        const email = JSON.parse(init.body).email;
        const u = cfg.users.find((x) => x.email === email);
        if (!u) throw Error("FIXTURE_EMAIL_DENIED");
        return { action: `${u.label}_PASSWORD_LOGIN`, identity: u.label };
      }
      if (path === "/auth/v1/token?grant_type=refresh_token") {
        const label = refreshLabel.get(JSON.parse(init.body).refresh_token);
        if (!label) throw Error("REFRESH_TOKEN_UNKNOWN");
        flags.aRefreshed = true;
        return { action: `${label}_REFRESH_AFTER_LOCAL_LOGOUT`, identity: label };
      }
      if (path === "/auth/v1/user") {
        if (!labelFromToken) throw Error("TOKEN_UNKNOWN");
        return { action: `${labelFromToken}_AUTH_USER`, identity: labelFromToken };
      }
      if (path === "/auth/v1/logout?scope=local") {
        if (!labelFromToken) throw Error("TOKEN_UNKNOWN");
        const cleanup = flags.loggedOut.has(labelFromToken)
          || (labelFromToken === "A" && flags.aLoggedOut && flags.aRefreshed);
        if (labelFromToken === "A" && !flags.aLoggedOut) flags.aLoggedOut = true;
        flags.loggedOut.add(labelFromToken);
        return { action: cleanup ? `${labelFromToken}_CLEANUP_LOGOUT` : `${labelFromToken}_LOCAL_LOGOUT`,
          identity: labelFromToken };
      }
      if (url.pathname === "/rest/v1/organization_members") {
        const uid = (url.searchParams.get("user_id") || "").replace(/^eq\./, "");
        const label = byUserId.get(uid);
        if (!label || label !== labelFromToken) throw Error("MEMBERSHIP_IDENTITY_DENIED");
        return { action: `${label}_${url.searchParams.has("organization_id") ? "EXPECTED" : "ACTIVE"}_MEMBERSHIP`,
          identity: label };
      }
      if (url.pathname === "/rest/v1/channel_connections") {
        if (!labelFromToken) throw Error("TOKEN_UNKNOWN");
        const org = (url.searchParams.get("organization_id") || "").replace(/^eq\./, "");
        const orgLabel = byOrg.get(org);
        if (!orgLabel) throw Error("ORG_UNKNOWN");
        if (url.searchParams.get("select") === "token_secret_ref")
          return { action: `${labelFromToken}_RESTRICTED_COLUMN`, identity: labelFromToken };
        if (orgLabel !== labelFromToken)
          return { action: `${labelFromToken}_CROSS_${orgLabel}`, identity: labelFromToken };
        if (labelFromToken === "A" && flags.aLoggedOut)
          return { action: "A_ACCESS_AFTER_LOCAL_LOGOUT", identity: "A" };
        if (labelFromToken === "B" && flags.aRefreshed)
          return { action: "B_DISPOSABLE_UNAFFECTED", identity: "B" };
        return { action: `${labelFromToken}_OWN_WITNESS`, identity: labelFromToken };
      }
      throw Error("PATH_DENIED");
    },
  };
}

export const EXPECTED_ACTIONS = ["A_PASSWORD_LOGIN","A_AUTH_USER","A_ACTIVE_MEMBERSHIP",
  "A_EXPECTED_MEMBERSHIP","B_PASSWORD_LOGIN","B_AUTH_USER","B_ACTIVE_MEMBERSHIP",
  "B_EXPECTED_MEMBERSHIP","A_OWN_WITNESS","B_OWN_WITNESS","A_CROSS_B","A_RESTRICTED_COLUMN",
  "B_CROSS_A","B_RESTRICTED_COLUMN","A_LOCAL_LOGOUT","A_REFRESH_AFTER_LOCAL_LOGOUT",
  "A_ACCESS_AFTER_LOCAL_LOGOUT","B_DISPOSABLE_UNAFFECTED","B_LOCAL_LOGOUT",
  "A_CLEANUP_LOGOUT","B_CLEANUP_LOGOUT"];
// Descritores canonicos completos (acao/identidade/metodo/path) na ordem do runGate.
export function expectedDescriptors(cfg) {
  const [A, B] = cfg.users;
  const head = (table, params) => `/rest/v1/${table}?${new URLSearchParams(params)}`;
  const member = (u, expected) => head("organization_members",
    { select: "organization_id", user_id: `eq.${u.userId}`, status: "eq.active",
      ...(expected ? { organization_id: `eq.${u.org}` } : {}) });
  const chan = (org, select = "organization_id") =>
    head("channel_connections", { select, organization_id: `eq.${org}` });
  const d = (action, identity, method, path) => ({ action, identity, method, path });
  return [
    d("A_PASSWORD_LOGIN","A","POST","/auth/v1/token?grant_type=password"),
    d("A_AUTH_USER","A","GET","/auth/v1/user"),
    d("A_ACTIVE_MEMBERSHIP","A","HEAD",member(A,false)),
    d("A_EXPECTED_MEMBERSHIP","A","HEAD",member(A,true)),
    d("B_PASSWORD_LOGIN","B","POST","/auth/v1/token?grant_type=password"),
    d("B_AUTH_USER","B","GET","/auth/v1/user"),
    d("B_ACTIVE_MEMBERSHIP","B","HEAD",member(B,false)),
    d("B_EXPECTED_MEMBERSHIP","B","HEAD",member(B,true)),
    d("A_OWN_WITNESS","A","HEAD",chan(A.org)),
    d("B_OWN_WITNESS","B","HEAD",chan(B.org)),
    d("A_CROSS_B","A","HEAD",chan(B.org)),
    d("A_RESTRICTED_COLUMN","A","HEAD",chan(A.org,"token_secret_ref")),
    d("B_CROSS_A","B","HEAD",chan(A.org)),
    d("B_RESTRICTED_COLUMN","B","HEAD",chan(B.org,"token_secret_ref")),
    d("A_LOCAL_LOGOUT","A","POST","/auth/v1/logout?scope=local"),
    d("A_REFRESH_AFTER_LOCAL_LOGOUT","A","POST","/auth/v1/token?grant_type=refresh_token"),
    d("A_ACCESS_AFTER_LOCAL_LOGOUT","A","HEAD",chan(A.org)),
    d("B_DISPOSABLE_UNAFFECTED","B","HEAD",chan(B.org)),
    d("B_LOCAL_LOGOUT","B","POST","/auth/v1/logout?scope=local"),
    d("A_CLEANUP_LOGOUT","A","POST","/auth/v1/logout?scope=local"),
    d("B_CLEANUP_LOGOUT","B","POST","/auth/v1/logout?scope=local"),
  ];
}
export async function runMission({ env, intentions, reservation, receiptPublicKeyJwk, intentionPublicKeyJwk,
    callerId, callerSigningKeyJwk, gatewayFetch = fetch, emit = () => {}, clock = () => Date.now() }) {
  const cfg = validateConfig(env); // canonico: fixtures exatos, SHA, aprovacoes
  if (env.CC524_EXECUTOR_DOMAIN !== "custodian") throw Error("CUSTODIAN_DOMAIN_REQUIRED");
  if (!receiptPublicKeyJwk) throw Error("RECEIPT_AUTHORITY_REQUIRED");
  if (!intentionPublicKeyJwk) throw Error("INTENTION_AUTHORITY_REQUIRED");
  if (!callerId || !callerSigningKeyJwk) throw Error("CALLER_AUTHORITY_REQUIRED");
  if (!Array.isArray(intentions) || intentions.length === 0) throw Error("INTENTIONS_REQUIRED");
  const cfgDigest = await configDigest(cfg);
  const descriptors = expectedDescriptors(cfg);
  const descriptorByAction = new Map(descriptors.map((d, i) => [d.action, { ...d, sequence_index: i }]));
  const descriptorsDigest = await sha256Hex(canonicalJson(descriptors));
  const byAction = new Map();
  let missionId = null, authorizationId = null, runId = null, sandboxId = null, execId = null;
  for (const item of intentions) {
    const p = item?.payload;
    const erro = validateIntentionSchema(p, Math.floor(clock() / 1000));
    if (erro) throw Error(`INTENTION_${erro.toUpperCase()}`);
    if (p.revision_sha !== cfg.reviewedSha) throw Error("INTENTION_REVISION_DENIED");
    if (p.config_digest !== cfgDigest) throw Error("INTENTION_CONFIG_DENIED");
    if (missionId === null) { missionId = p.mission_id; authorizationId = p.authorization_id;
      runId = p.run_id; sandboxId = p.sandbox_id; execId = p.exec_id; }
    if (p.mission_id !== missionId || p.authorization_id !== authorizationId
        || p.run_id !== runId || p.sandbox_id !== sandboxId || p.exec_id !== execId)
      throw Error("INTENTION_MISSION_MIXED");
    const desc = descriptorByAction.get(p.action);
    if (!desc || desc.identity !== p.identity || desc.method !== p.method || desc.path !== p.path
        || desc.sequence_index !== p.sequence_index)
      throw Error(`INTENTION_DESCRIPTOR_DENIED_${p.action}`);
    if (byAction.has(p.action)) throw Error("INTENTION_ACTION_DUPLICATED");
    byAction.set(p.action, item);
  }
  // Preflight completo antes do primeiro efeito: plano exato, digest do plano
  // e assinatura de TODAS as intencoes pela autoridade externa.
  const actions = [...byAction.keys()];
  if (actions.sort().join(",") !== [...EXPECTED_ACTIONS].sort().join(","))
    throw Error("INTENTION_PLAN_INCOMPLETE");
  const expectedPlan = await planDigest({ authorization_id: authorizationId, mission_id: missionId,
    run_id: runId, sandbox_id: sandboxId, exec_id: execId,
    config_digest: cfgDigest, revision_sha: cfg.reviewedSha, actions: EXPECTED_ACTIONS, descriptors });
  for (const item of intentions) {
    if (item.payload.plan_digest !== expectedPlan) throw Error("INTENTION_PLAN_DENIED");
    if (!(await verifyEd25519(intentionPublicKeyJwk, item.payload, item.signature || "")))
      throw Error("INTENTION_SIGNATURE_DENIED");
  }
  // Reserva exclusiva da missao/autorizacao/run/sandbox/exec ANTES do primeiro
  // efeito, assinada pela autoridade externa; segundo run (mesmo nova
  // autorizacao) e bloqueado no DO sem reconciliacao + decisao canonica.
  const rp = reservation?.payload;
  if (!rp || validateReservationSchema(rp, Math.floor(clock() / 1000))
      || rp.authorization_id !== authorizationId || rp.mission_id !== missionId
      || rp.run_id !== runId || rp.sandbox_id !== sandboxId || rp.exec_id !== execId
      || rp.plan_digest !== expectedPlan || rp.config_digest !== cfgDigest
      || rp.revision_sha !== cfg.reviewedSha || rp.descriptors_digest !== descriptorsDigest
      || rp.actions.join(",") !== EXPECTED_ACTIONS.join(",")
      || !(await verifyEd25519(intentionPublicKeyJwk, rp, reservation.signature || "")))
    throw Error("MISSION_RESERVATION_DENIED");
  const reserveResp = await gatewayFetch(`${GATEWAY_URL}/__agencia_reserve`, {
    method: "POST", cache: "no-store", redirect: "manual",
    signal: AbortSignal.timeout(15000),
    headers: { "content-type": "application/json", "x-agencia-caller": callerId,
      "x-agencia-caller-signature": await signEd25519(callerSigningKeyJwk,
        { caller_id: callerId, reservation_digest: await sha256Hex(canonicalJson(rp)) }) },
    body: JSON.stringify({ reservation: rp, signature: reservation.signature }) });
  const acquired = await reserveResp.json().catch(()=>null);
  if (reserveResp.status !== 200 || acquired?.reserved !== true || acquired.existing)
    throw Error(`MISSION_RESERVATION_BLOCKED_${reserveResp.status}`);
  const deriver = makeActionDeriver(cfg);
  const receipts = []; const records = []; let nextAction=0;
  const transport = async (urlString, init = {}) => {
    const url = new URL(urlString);
    if (url.origin !== BASE) throw Error("TRANSPORT_HOST_DENIED");
    if (!(url.pathname.startsWith("/auth/v1/") || url.pathname.startsWith("/rest/v1/")))
      throw Error("TRANSPORT_PATH_DENIED");
    let { action, identity } = deriver.derive(url, init);
    if (action.endsWith("_LOCAL_LOGOUT") && EXPECTED_ACTIONS[nextAction] !== action)
      action = `${identity}_CLEANUP_LOGOUT`;
    const item = byAction.get(action);
    if (!item) throw Error(`INTENTION_MISSING_${action}`);
    byAction.delete(action); // uso unico local; autoridade duravel e o DO do gateway
    const p = item.payload;
    const path = url.pathname + url.search;
    if (p.identity !== identity || p.method !== (init.method || "GET") || p.path !== path)
      throw Error(`INTENTION_DIVERGENT_${action}`);
    const digest = await requestDigest({ method: p.method, path, identity, action,
      bodyText: typeof init.body === "string" ? init.body : "" });
    if (digest !== p.request_digest) throw Error(`INTENTION_DIGEST_DENIED_${action}`);
    const callerPayload = { caller_id: callerId, authorization_id: authorizationId,
      mission_id: missionId, run_id: runId, sandbox_id: sandboxId, exec_id: execId,
      sequence_index: p.sequence_index, action, jti: p.jti };
    const headers = { ...(init.headers || {}),
      "x-agencia-intention": b64urlJson(p), "x-agencia-signature": item.signature,
      "x-agencia-caller": callerId,
      "x-agencia-caller-signature": await signEd25519(callerSigningKeyJwk, callerPayload) };
    // Preserva timeout (signal do runner) e cache no-store; sem retry.
    const resp = await gatewayFetch(`${GATEWAY_URL}${path}`, {
      method: init.method || "GET", headers, body: init.body, redirect: "manual",
      cache: init.cache || "no-store",
      signal: init.signal || AbortSignal.timeout(15000) });
    let bodyBuf;
    // Recibo obrigatorio e verificavel; ausencia/invalidade = falha (efeito incerto).
    const receiptB64 = resp.headers.get("x-agencia-receipt");
    const receiptSig = resp.headers.get("x-agencia-receipt-signature");
    if (!receiptB64 || !receiptSig) throw Error(`RECEIPT_MISSING_${action}`);
    let receipt;
    try { receipt = parseB64urlJson(receiptB64); }
    catch { throw Error(`RECEIPT_INVALID_${action}`); }
    if (validateReceiptSchema(receipt)) throw Error(`RECEIPT_INVALID_${action}`);
    if (!(await verifyEd25519(receiptPublicKeyJwk, receipt, receiptSig)))
      throw Error(`RECEIPT_SIGNATURE_INVALID_${action}`);
    const cr = /^(?:\d+-\d+|\*)\/(\d+)$/.exec(resp.headers.get("content-range") || "");
    const expected = { authorization_id: authorizationId, mission_id: missionId, run_id: runId,
      sandbox_id: sandboxId, exec_id: execId, action,
      identity, jti: p.jti, revision_sha: cfg.reviewedSha, method: p.method, path,
      intention_digest: await sha256Hex(canonicalJson(p)), config_digest: cfgDigest,
      plan_digest: expectedPlan };
    for (const [k, val] of Object.entries(expected))
      if (receipt[k] !== val) throw Error(`RECEIPT_BINDING_INVALID_${action}_${k}`);
    const itemEvidence={receipt,signature:receiptSig,envelope_b64:receiptB64,
      body_matches:false};
    receipts.push(itemEvidence);
    const f=resp.headers.get("x-agencia-failure"),fs=resp.headers.get("x-agencia-failure-signature");
    if(f&&fs){
      const proof=parseB64urlJson(f);
      if(proof.intention_digest===expected.intention_digest && proof.error_envelope===receiptB64 &&
        proof.error_signature===receiptSig && await verifyEd25519(receiptPublicKeyJwk,proof,fs)){
        itemEvidence.failure={proof,signature:fs,envelope_b64:f};
        if(proof.original_envelope&&proof.original_signature){
          const original=parseB64urlJson(proof.original_envelope);
          if(!validateReceiptSchema(original)&&Object.entries(expected).every(([k,v])=>original[k]===v)&&
            await verifyEd25519(receiptPublicKeyJwk,original,proof.original_signature))
            itemEvidence.original={receipt:original,signature:proof.original_signature,envelope_b64:proof.original_envelope};
        }
        if(proof.stored_envelope&&proof.stored_signature){
          const stored=parseB64urlJson(proof.stored_envelope);
          if(!validateReceiptSchema(stored)&&Object.entries(expected).every(([k,v])=>stored[k]===v)&&
            await verifyEd25519(receiptPublicKeyJwk,stored,proof.stored_signature))
            itemEvidence.stored={receipt:stored,signature:proof.stored_signature,envelope_b64:proof.stored_envelope};
        }
      }
    }
    try{bodyBuf=init.method==="HEAD"?new ArrayBuffer(0):await resp.arrayBuffer();
      itemEvidence.body_matches=receipt.body_sha256===await sha256Hex(bodyBuf);
    }catch{throw Error(`RECEIPT_BODY_UNAVAILABLE_${action}`);}
    if(!itemEvidence.body_matches || receipt.classification==="EFFECT_UNCERTAIN") throw Error(`EFFECT_UNCERTAIN_${action}`);
    if (receipt.status !== resp.status) throw Error(`RECEIPT_BINDING_INVALID_${action}_status`);
    if (receipt.count !== (cr ? Number(cr[1]) : null))
      throw Error(`RECEIPT_BINDING_INVALID_${action}_count`);
    let json=null; try { json=JSON.parse(new TextDecoder().decode(bodyBuf)); } catch {}
    if(EXPECTED_ACTIONS[nextAction]===action && eligibleOutcome(action,resp.status,receipt.count,json))nextAction++;
    if (action.endsWith("_PASSWORD_LOGIN") && resp.status === 200) {
      try { deriver.learn(identity, JSON.parse(new TextDecoder().decode(bodyBuf))); } catch {}
    }
    return new Response(init.method === "HEAD" || [204, 304].includes(resp.status) ? null : bodyBuf,
      { status: resp.status, headers: resp.headers });
  };
  try {
    await runGate(env, { transport, clock,
      emit: (r) => { records.push(r); emit(r); } });
  } catch (e) {
    // Falha parcial: evidencia completa preservada e exportavel.
    e.receipts = receipts; e.records = records;
    e.mission_id = missionId; e.authorization_id = authorizationId; e.run_id=runId; e.sandbox_id=sandboxId; e.exec_id=execId;
    throw e;
  }
  return { records, receipts, mission_id: missionId, authorization_id: authorizationId,
    run_id: runId, sandbox_id: sandboxId, exec_id: execId,
    unused_intentions: [...byAction.keys()] };
}
