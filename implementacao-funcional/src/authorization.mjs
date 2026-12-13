import { sign as cryptoSign, verify as cryptoVerify, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { canonical, readReceipts } from './receipt.mjs';
import { normalizeRepo } from './render.mjs';

// Autorização Governança verificável (Ed25519, crypto nativo).
// Artefato: {decisionId, action, serviceId, from, to, deploy, revoke,
// approvers, issuedAt, expiresAt, nonce, signature(base64 sobre JSON
// canônico do payload sem a assinatura)}. A chave privada vive só com
// o Governança (env/arquivo dele, nunca gravada por esta ferramenta);
// aqui só se assina sob demanda explícita (`authorize sign`) e se
// verifica localmente com a chave pública configurável.
// Live (rebind / broker rotate+revoke / credentials) EXIGE artefato
// válido, em escopo e validade, nonce não reutilizado (contra recibos).
export const AUTH_ACTIONS = new Set(['rebind', 'broker-rotate', 'broker-revoke', 'credentials']);

function normalizeApprover(a) {
  return String(a || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').trim();
}

export function signAuthorization(payload, privateKeyPem) {
  const body = { nonce: randomUUID(), issuedAt: new Date().toISOString(), ...payload };
  delete body.signature;
  if (!AUTH_ACTIONS.has(body.action)) throw new Error(`AUTHORIZATION_INVALID: action desconhecida ${body.action}`);
  return { ...body, signature: cryptoSign(null, Buffer.from(canonical(body)), privateKeyPem).toString('base64') };
}

// Atestado de passo humano assistido (Dashboard Git Credentials /
// custódia broker): mesma assinatura Ed25519, payload próprio.
export function signAttestation(payload, privateKeyPem) {
  const body = { kind: 'assisted-step-attestation', issuedAt: new Date().toISOString(), ...payload };
  delete body.signature;
  return { ...body, signature: cryptoSign(null, Buffer.from(canonical(body)), privateKeyPem).toString('base64') };
}

export function verifySigned(artifact, publicKeyPem) {
  if (!artifact || typeof artifact !== 'object' || !artifact.signature) return false;
  if (!publicKeyPem) return false;
  const { signature, ...body } = artifact;
  try {
    return cryptoVerify(null, Buffer.from(canonical(body)), publicKeyPem, Buffer.from(signature, 'base64'));
  } catch { return false; }
}

function sideMatches(expected, actual) {
  if (expected == null) return true;
  if (typeof expected === 'string' || typeof actual === 'string') return String(expected) === String(actual);
  if (expected.repo && normalizeRepo(expected.repo) !== normalizeRepo(actual?.repo)) return false;
  if (expected.branch && expected.branch !== actual?.branch) return false;
  if (expected.gitCredentials && expected.gitCredentials !== actual?.gitCredentials) return false;
  if (expected.credential && expected.credential !== actual?.credential) return false;
  return true;
}

// Retorna {ok, errors[]} — nunca lança por artefato ruim (o chamador
// decide STOP com a lista completa).
export function verifyAuthorization(artifact, publicKeyPem, {
  action, serviceId, from = null, to = null, deploy = false, revoke = false,
  workspaceId = null, identity = null, sha = null, substitute = null,
  now = new Date(), receipts = [],
} = {}) {
  const errors = [];
  if (!artifact) return { ok: false, errors: ['AUTHORIZATION_MISSING: nenhum artefato de autorização fornecido'] };
  if (!publicKeyPem) errors.push('AUTHORIZATION_NO_PUBLIC_KEY: GOVERNANCE_PUBLIC_KEY(_PATH) não configurada');
  else if (!verifySigned(artifact, publicKeyPem)) errors.push('AUTHORIZATION_BAD_SIGNATURE: assinatura Ed25519 inválida');
  if (!artifact.decisionId) errors.push('AUTHORIZATION_INVALID: decisionId ausente');
  if (action && artifact.action !== action) errors.push(`AUTHORIZATION_SCOPE: action ${artifact.action} ≠ ${action}`);
  if (serviceId && artifact.serviceId !== serviceId) errors.push(`AUTHORIZATION_SCOPE: serviceId ${artifact.serviceId} ≠ ${serviceId}`);
  if (from && !sideMatches(from, artifact.from)) errors.push('AUTHORIZATION_SCOPE: from diverge do estado atual');
  if (to && !sideMatches(to, artifact.to)) errors.push('AUTHORIZATION_SCOPE: to diverge do alvo pedido (override de repo/branch/credencial só via autorização assinada)');
  if (deploy && artifact.deploy !== true) errors.push('AUTHORIZATION_SCOPE: deploy não autorizado no artefato');
  if (revoke && artifact.revoke !== true) errors.push('AUTHORIZATION_SCOPE: revoke não autorizado no artefato');
  // Vínculo fail-closed (VKB 7665095613 #2): quando o gate informa
  // workspace/identidade/SHA/substituto, o artefato TEM de trazê-los
  // idênticos — ausência é recusa, não passe livre.
  if (workspaceId && artifact.workspaceId !== workspaceId) errors.push(`AUTHORIZATION_WORKSPACE: workspaceId ${artifact.workspaceId || '(ausente)'} ≠ ${workspaceId}`);
  if (identity) {
    const ai = artifact.identity || {};
    if (Number(ai.appId) !== Number(identity.appId) || Number(ai.installationId) !== Number(identity.installationId)
        || String(ai.accountLogin || '').toLowerCase() !== String(identity.accountLogin || '').toLowerCase()) {
      errors.push('AUTHORIZATION_IDENTITY: identidade do artefato (appId/installationId/accountLogin) ausente ou divergente da identidade provada');
    }
  }
  if (sha && artifact.to?.sha !== sha) errors.push(`AUTHORIZATION_SHA: to.sha ${artifact.to?.sha || '(ausente)'} ≠ SHA da branch alvo ${sha}`);
  if (substitute) {
    const as = artifact.substitute || {};
    for (const k of ['consumer', 'version', 'custodian']) {
      if (!as[k] || as[k] !== substitute[k]) errors.push(`AUTHORIZATION_SUBSTITUTE: substitute.${k} ausente/divergente`);
    }
  }
  const approvers = (artifact.approvers || []).map(normalizeApprover);
  if (!approvers.includes('governanca')) errors.push('AUTHORIZATION_APPROVERS: Governança não consta nos approvers');
  if (!approvers.includes('cyber')) errors.push('AUTHORIZATION_APPROVERS: Cyber não consta nos approvers');
  const issued = Date.parse(artifact.issuedAt || '');
  const expires = Date.parse(artifact.expiresAt || '');
  if (!Number.isFinite(expires)) errors.push('AUTHORIZATION_INVALID: expiresAt ausente/inválido');
  else if (now.getTime() > expires) errors.push('AUTHORIZATION_EXPIRED: artefato expirado');
  if (Number.isFinite(issued) && issued > now.getTime() + 5 * 60 * 1000) errors.push('AUTHORIZATION_INVALID: issuedAt no futuro');
  if (!artifact.nonce) errors.push('AUTHORIZATION_INVALID: nonce ausente');
  else if (receipts.some((r) => r.authorization?.nonce === artifact.nonce || Object.values(r.authorizations || {}).some((a) => a?.nonce === artifact.nonce))) {
    errors.push('AUTHORIZATION_NONCE_REPLAY: nonce já usado em recibo anterior');
  }
  return { ok: errors.length === 0, errors };
}

export function verifyAttestation(attestation, publicKeyPem, { serviceId, toCredential, consumer = null, version = null, custodian = null, now = new Date() } = {}) {
  const errors = [];
  if (!attestation) return { ok: false, errors: ['ATTESTATION_MISSING: passo assistido (Dashboard) sem atestado assinado'] };
  if (!publicKeyPem) errors.push('ATTESTATION_NO_PUBLIC_KEY: chave pública não configurada');
  else if (!verifySigned(attestation, publicKeyPem)) errors.push('ATTESTATION_BAD_SIGNATURE: assinatura inválida');
  if (attestation.kind !== 'assisted-step-attestation') errors.push('ATTESTATION_INVALID: kind inesperado');
  if (serviceId && attestation.serviceId !== serviceId) errors.push(`ATTESTATION_SCOPE: serviceId ${attestation.serviceId} ≠ ${serviceId}`);
  if (toCredential && attestation.toCredential !== toCredential) errors.push(`ATTESTATION_SCOPE: toCredential ${attestation.toCredential} ≠ ${toCredential}`);
  if (!attestation.actor) errors.push('ATTESTATION_INVALID: actor (quem executou o passo humano) ausente');
  if (consumer && attestation.consumer !== consumer) errors.push('ATTESTATION_PROVENANCE: consumer ausente/divergente');
  if (version && attestation.version !== version) errors.push('ATTESTATION_PROVENANCE: version ausente/divergente');
  if (custodian && attestation.custodian !== custodian) errors.push('ATTESTATION_PROVENANCE: custodian ausente/divergente');
  if (!attestation.at) errors.push('ATTESTATION_INVALID: at (quando) ausente');
  const expires = Date.parse(attestation.expiresAt || '');
  if (Number.isFinite(expires) && now.getTime() > expires) errors.push('ATTESTATION_EXPIRED: atestado expirado');
  return { ok: errors.length === 0, errors };
}

function loadJsonFile(path) { return JSON.parse(readFileSync(path, 'utf8')); }

// Carrega artefatos de --authorization <arquivo>, AUTHORIZATION_PATH ou
// AUTHORIZATION_DIR (vários .json; o verificador escolhe o que casa).
export function loadArtifacts({ path = '', dir = '' } = {}) {
  const out = [];
  if (path) { if (!existsSync(path)) throw new Error(`Artefato não encontrado: ${path}`); out.push(loadJsonFile(path)); }
  if (dir && existsSync(dir)) {
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) out.push(loadJsonFile(join(dir, f)));
  }
  return out;
}

// Gate live: encontra artefato que verifica; senão STOP com os motivos
// do melhor candidato (ou ausência). Retorna resumo p/ recibo.
export function requireAuthorization({ artifacts, publicKeyPem, receiptPath, ...scope }) {
  const receipts = receiptPath ? readReceipts(receiptPath) : [];
  let best = null;
  for (const artifact of artifacts || []) {
    const v = verifyAuthorization(artifact, publicKeyPem, { ...scope, receipts });
    if (v.ok) {
      return {
        decisionId: artifact.decisionId, action: artifact.action, serviceId: artifact.serviceId,
        approvers: artifact.approvers, nonce: artifact.nonce, expiresAt: artifact.expiresAt,
        workspaceId: artifact.workspaceId || null, identity: artifact.identity || null,
        to: artifact.to || null, substitute: artifact.substitute || null,
      };
    }
    if (!best || v.errors.length < best.errors.length) best = v;
  }
  const reasons = best ? best.errors.join('; ') : 'AUTHORIZATION_MISSING: nenhum artefato (use --authorization ou AUTHORIZATION_PATH/DIR)';
  throw new Error(`AUTHORIZATION_STOP: live recusado sem autorização Governança+Cyber válida — ${reasons}`);
}

export function findAttestation({ attestations, publicKeyPem, serviceId, toCredential, consumer = null, version = null, custodian = null }) {
  let best = null;
  for (const att of attestations || []) {
    const v = verifyAttestation(att, publicKeyPem, { serviceId, toCredential, consumer, version, custodian });
    if (v.ok) return { attestation: att, summary: { actor: att.actor, at: att.at, serviceId: att.serviceId, fromCredential: att.fromCredential || null, toCredential: att.toCredential, step: att.step || null, consumer: att.consumer || null, version: att.version || null, custodian: att.custodian || null } };
    if (!best || v.errors.length < best.errors.length) best = v;
  }
  return { attestation: null, errors: best ? best.errors : ['ATTESTATION_MISSING'] };
}

export function pemFromEnvValue(value) {
  if (!value) return '';
  return value.includes('BEGIN') ? value.replace(/\\n/g, '\n') : value;
}

export function loadPublicKey(cfg) {
  if (cfg.governancePublicKeyPath) return readFileSync(cfg.governancePublicKeyPath, 'utf8');
  return pemFromEnvValue(cfg.governancePublicKey || '');
}
