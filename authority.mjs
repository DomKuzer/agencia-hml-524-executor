// Autoridade externa de intencao/recibo (#524, correcao 7593335569 item 3).
// O executor/gateway apenas VERIFICAM assinaturas Ed25519 com chaves publicas;
// nao emitem intencao, nao geram JTI e nao assinam o proprio recibo como prova.
export const GATEWAY_URL = "https://agencia-hml-524-gateway.rogger-rep-agencia-hml-524.workers.dev";
export const BASE_HML = "https://jdwddzodccebgaskzpnd.supabase.co";
const enc = new TextEncoder();
export const b64url = (b) => { const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  let bin = ""; for (const x of u) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
export const b64urlDecode = (s) => { const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)); };
export const b64urlJson = (o) => b64url(enc.encode(JSON.stringify(o)));
export const parseB64urlJson = (s) => JSON.parse(new TextDecoder().decode(b64urlDecode(s)));
export function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}
export async function sha256Hex(data) {
  const buf = typeof data === "string" ? enc.encode(data) : data;
  const h = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function importJwk(jwk, usages) {
  const parsed = typeof jwk === "string" ? JSON.parse(jwk) : jwk;
  return crypto.subtle.importKey("jwk", parsed, { name: "Ed25519" }, false, usages);
}
export async function verifyEd25519(publicJwk, payloadObj, signatureB64url) {
  try {
    const key = await importJwk(publicJwk, ["verify"]);
    const sig = b64urlDecode(signatureB64url);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, enc.encode(canonicalJson(payloadObj)));
  } catch { return false; }
}
export async function signEd25519(privateJwk, payloadObj) {
  const key = await importJwk(privateJwk, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, enc.encode(canonicalJson(payloadObj)));
  return b64url(sig);
}
const isStr = (v, max = 256) => typeof v === "string" && v.length > 0 && v.length <= max;
export const INTENTION_FIELDS = ["v","authorization_id","mission_id","action","identity","method","path","request_digest","config_digest","plan_digest","revision_sha","aud","jti","iat","exp"];
export function validateIntentionSchema(p, agoraS = Math.floor(Date.now() / 1000)) {
  if (!p || typeof p !== "object" || Array.isArray(p)) return "intencao_malformada";
  if (Object.keys(p).sort().join(",") !== [...INTENTION_FIELDS].sort().join(",")) return "intencao_schema";
  if (p.v !== 1 || !isStr(p.authorization_id) || !isStr(p.mission_id) || !isStr(p.action, 96)
      || !["A","B"].includes(p.identity) || !isStr(p.method, 8) || !isStr(p.path, 512)
      || !/^[a-f0-9]{64}$/.test(p.request_digest || "") || !/^[a-f0-9]{64}$/.test(p.config_digest || "") || !/^[a-f0-9]{64}$/.test(p.plan_digest || "")
      || !/^[a-f0-9]{40}$/.test(p.revision_sha || "") || p.aud !== GATEWAY_URL
      || !isStr(p.jti) || !Number.isInteger(p.iat) || !Number.isInteger(p.exp)) return "intencao_schema";
  if (!(p.exp > agoraS && p.iat <= agoraS + 30 && p.exp - p.iat <= 900)) return "intencao_janela";
  return null;
}
// Digest do descritor nao-secreto da requisicao: vincula metodo/path/query/identidade
// e campos nao secretos do corpo (email/grant_type), nunca senha/token.
export async function requestDigest({ method, path, identity, action, bodyText = "" }) {
  let bodyScope = {};
  if (bodyText) {
    try { const b = JSON.parse(bodyText);
      bodyScope = { keys: Object.keys(b).sort(), email: b.email ?? null,
        grant_type: new URLSearchParams(path.split("?")[1] || "").get("grant_type") };
    } catch { bodyScope = { unparseable: true }; }
  }
  return sha256Hex(canonicalJson({ method, path, identity, action, bodyScope }));
}
export async function configDigest(cfg) {
  return sha256Hex(canonicalJson({
    reviewedSha: cfg.reviewedSha, approval: cfg.approval, policy: cfg.policy, binding: cfg.binding,
    users: cfg.users.map((u) => ({ label: u.label, email: u.email, userId: u.userId, org: u.org })),
  }));
}
export const RECEIPT_FIELDS = ["v","authorization_id","mission_id","action","identity","jti","intention_digest","config_digest","plan_digest","revision_sha","method","path","status","count","classification","body_sha256","sandbox_id","exec_id","ts"];
export function validateReceiptSchema(r) {
  if (!r || typeof r !== "object") return "recibo_malformado";
  if (Object.keys(r).sort().join(",") !== [...RECEIPT_FIELDS].sort().join(",")) return "recibo_schema";
  if (r.v !== 1 || !Number.isInteger(r.status) || !(r.count === null || Number.isInteger(r.count))
      || !/^[a-f0-9]{64}$/.test(r.intention_digest || "") || !/^[a-f0-9]{64}$/.test(r.body_sha256 || ""))
    return "recibo_schema";
  return null;
}

// Plano completo de acoes da missao: digest vincula autorizacao+missao+config+revisao+acoes.
export async function planDigest({ authorization_id, mission_id, config_digest, revision_sha, actions }) {
  return sha256Hex(canonicalJson({ authorization_id, mission_id, config_digest, revision_sha,
    actions: [...actions].sort() }));
}
