import { sign as cryptoSign, verify as cryptoVerify, randomUUID, createHash } from 'node:crypto';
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
  const { signature, cyberCountersignature, ...body } = artifact;
  try {
    return cryptoVerify(null, Buffer.from(canonical(body)), publicKeyPem, Buffer.from(signature, 'base64'));
  } catch { return false; }
}

// Contra-assinatura Cyber INDEPENDENTE (convergência #2): approvers são
// strings assinadas pela mesma chave e não provam duas decisões. Live
// exige (a) contra-assinatura Ed25519 da Cyber sobre o artefato da
// Governança, ou (b) cyberOpinion {checkpointId, sha256} idêntico ao
// parecer imutável pinado na raiz de confiança (Event Bridge One,
// PR #524). Sem um dos dois, strings não autorizam.
export function countersignAuthorization(artifact, cyberPrivateKeyPem, { checkpointId = null } = {}) {
  const { cyberCountersignature, ...body } = artifact;
  const signature = cryptoSign(null, Buffer.from(canonical(body)), cyberPrivateKeyPem).toString('base64');
  return { ...artifact, cyberCountersignature: { by: 'cyber', checkpointId, signature } };
}
export function verifyCountersignature(artifact, cyberPublicKeyPem) {
  const cs = artifact?.cyberCountersignature;
  if (!cs?.signature || !cyberPublicKeyPem) return false;
  const { cyberCountersignature, ...body } = artifact;
  try {
    return cryptoVerify(null, Buffer.from(canonical(body)), cyberPublicKeyPem, Buffer.from(cs.signature, 'base64'));
  } catch { return false; }
}

// Raiz de confiança fixada FORA do executor: arquivo do custodiante
// {governancePublicKey, cyberPublicKey, cyberOpinion{checkpointId,
// sha256}, anchorCustodian} cujo SHA-256 tem de conferir com o pin
// publicado em checkpoint imutável (TRUST_ROOT_SHA256). Chave pública
// solta configurável pelo executor não é âncora.
export function loadTrustRoot(cfg) {
  if (!cfg.trustRootPath) return null;
  const raw = readFileSync(cfg.trustRootPath, 'utf8');
  const fingerprint = createHash('sha256').update(raw).digest('hex');
  if (!cfg.trustRootSha256) {
    throw new Error('TRUST_ROOT_UNPINNED: TRUST_ROOT_PATH sem TRUST_ROOT_SHA256 (fingerprint publicado em checkpoint). STOP.');
  }
  if (fingerprint !== cfg.trustRootSha256.toLowerCase()) {
    throw new Error(`TRUST_ROOT_FINGERPRINT_MISMATCH: arquivo ${fingerprint} ≠ pin ${cfg.trustRootSha256}. STOP.`);
  }
  const root = JSON.parse(raw);
  if (!root.governancePublicKey || !root.cyberPublicKey) {
    throw new Error('TRUST_ROOT_INVALID: governancePublicKey e cyberPublicKey são obrigatórias na raiz de confiança.');
  }
  return { ...root, fingerprint };
}
export function evidenceOpts(cfg) {
  return { externalAnchorDir: cfg.evidenceAnchorDir || '', genesisDecisionId: cfg.evidenceGenesisDecisionId || '' };
}

function sideMatches(expected, actual) {
  if (expected == null) return true;
  if (typeof expected === 'string' || typeof actual === 'string') return String(expected) === String(actual);
  if (expected.repo && normalizeRepo(expected.repo) !== normalizeRepo(actual?.repo)) return false;
  if (expected.branch && expected.branch !== actual?.branch) return false;
  if (expected.gitCredentials && expected.gitCredentials !== actual?.gitCredentials) return false;
  if (expected.credential && expected.credential !== actual?.credential) return false;
  if (expected.credentialId && expected.credentialId !== actual?.credentialId) return false;
  if (expected.installationId && Number(expected.installationId) !== Number(actual?.installationId)) return false;
  if (expected.repoId && Number(expected.repoId) !== Number(actual?.repoId)) return false;
  return true;
}

// Retorna {ok, errors[]} — nunca lança por artefato ruim (o chamador
// decide STOP com a lista completa).
export function verifyAuthorization(artifact, publicKeyPem, {
  action, serviceId, from = null, to = null, deploy = false, revoke = false,
  workspaceId = null, identity = null, sha = null, substitute = null,
  now = new Date(), receipts = [], trustRoot = null, executor = null,
  requireRecovery = false, snapshotSha256 = null, manifestSha256 = null,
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
  if (snapshotSha256 && artifact.snapshotSha256 !== snapshotSha256) errors.push(`AUTHORIZATION_SNAPSHOT: snapshotSha256 ${artifact.snapshotSha256 || '(ausente)'} ≠ ${snapshotSha256} (delta 7672460257)`);
  if (manifestSha256 && artifact.manifestSha256 !== manifestSha256) errors.push(`AUTHORIZATION_MANIFEST: manifestSha256 ${artifact.manifestSha256 || '(ausente)'} ≠ ${manifestSha256} (delta 7672460257)`);
  if (sha && artifact.to?.sha !== sha) errors.push(`AUTHORIZATION_SHA: to.sha ${artifact.to?.sha || '(ausente)'} ≠ SHA da branch alvo ${sha}`);
  if (substitute) {
    const as = artifact.substitute || {};
    for (const k of ['consumer', 'version', 'custodian']) {
      if (!as[k] || as[k] !== substitute[k]) errors.push(`AUTHORIZATION_SUBSTITUTE: substitute.${k} ausente/divergente`);
    }
  }
  if (trustRoot) {
    if (!publicKeyPem || publicKeyPem.trim() !== String(trustRoot.governancePublicKey).trim()) {
      errors.push('TRUST_ROOT_KEY_MISMATCH: chave da Governança não é a da raiz de confiança pinada');
    }
    const countersigned = verifyCountersignature(artifact, trustRoot.cyberPublicKey);
    const opinion = artifact.cyberOpinion || {};
    const opinionPinned = Boolean(trustRoot.cyberOpinion?.checkpointId
      && Number(opinion.checkpointId) === Number(trustRoot.cyberOpinion.checkpointId)
      && opinion.sha256 && opinion.sha256 === trustRoot.cyberOpinion.sha256);
    if (!countersigned && !opinionPinned) {
      errors.push('AUTHORIZATION_CYBER_UNPROVEN: sem contra-assinatura Cyber válida nem cyberOpinion idêntico ao parecer imutável pinado; approvers (strings) não provam decisão independente');
    }
    if (executor && artifact.executor !== executor) {
      errors.push(`AUTHORIZATION_EXECUTOR: executor nominal ${artifact.executor || '(ausente)'} ≠ ${executor}`);
    }
    if (requireRecovery && artifact.recovery?.deploy !== true) {
      errors.push('AUTHORIZATION_RECOVERY: recuperação (deploy de rollback) não autorizada explicitamente no artefato');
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

export function verifyAttestation(attestation, publicKeyPem, { serviceId, toCredential, consumer = null, version = null, custodian = null, now = new Date(), strict = null } = {}) {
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
  // Atestado ESTRITO (convergência #1/#2): passo Dashboard só prova com
  // vínculo completo — decisão, workspace, serviço, repo ID/branch/SHA,
  // identidade real (conta/credencial/instalação), estado anterior e
  // alvo, validade obrigatória e recuperação. Sem isso, reaproveitável.
  if (strict) {
    if (!Number.isFinite(expires)) errors.push('ATTESTATION_STRICT: expiresAt obrigatório e válido');
    const required = ['decisionId', 'workspaceId', 'serviceId', 'repoId', 'repoFullName', 'branch', 'credentialId', 'installationId', 'providerAccountId', 'providerAccountLogin', 'providerAccountType', 'repositorySelection', 'repoAccess', 'previousCredentialId', 'recoveryControl'];
    for (const k of required) {
      if (attestation[k] == null || attestation[k] === '') errors.push(`ATTESTATION_STRICT: ${k} ausente`);
    }
    for (const [k, v] of Object.entries(strict)) {
      if (v == null) continue;
      const actual = attestation[k];
      const match = typeof v === 'number' ? Number(actual) === v : String(actual ?? '') === String(v);
      if (!match) errors.push(`ATTESTATION_STRICT: ${k} ${actual ?? '(ausente)'} ≠ ${v}`);
    }
    if (attestation.repoAccess && attestation.repoAccess !== 'read') errors.push(`ATTESTATION_STRICT: repoAccess ${attestation.repoAccess} ≠ read (acesso exato mínimo)`);
    if (attestation.recoveryControl !== true) errors.push('ATTESTATION_STRICT: recoveryControl deve ser true (controle da recuperação comprovado)');
    if (String(attestation.providerAccountLogin || '').toLowerCase().includes('luciana')) errors.push('ATTESTATION_STRICT: identidade Luciana recusada (nunca automação)');
  }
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
export function requireAuthorization({ artifacts, publicKeyPem, receiptPath, trustRoot = null, requireTrustRoot = false, ...scope }) {
  if (requireTrustRoot && !trustRoot) {
    throw new Error('AUTHORIZATION_STOP: TRUST_ROOT_MISSING — live exige raiz de confiança pinada (TRUST_ROOT_PATH+TRUST_ROOT_SHA256). Chave solta do executor não autoriza.');
  }
  const receipts = receiptPath ? readReceipts(receiptPath) : [];
  let best = null;
  for (const artifact of artifacts || []) {
    const v = verifyAuthorization(artifact, publicKeyPem, { ...scope, receipts, trustRoot });
    if (v.ok) {
      return {
        decisionId: artifact.decisionId, action: artifact.action, serviceId: artifact.serviceId,
        approvers: artifact.approvers, nonce: artifact.nonce, expiresAt: artifact.expiresAt,
        workspaceId: artifact.workspaceId || null, identity: artifact.identity || null,
        to: artifact.to || null, from: artifact.from || null, substitute: artifact.substitute || null,
        executor: artifact.executor || null, recovery: artifact.recovery || null,
        snapshotSha256: artifact.snapshotSha256 || null, manifestSha256: artifact.manifestSha256 || null,
        cyberOpinion: artifact.cyberOpinion || null,
        cyberCountersigned: Boolean(artifact.cyberCountersignature),
        trustRootFingerprint: trustRoot?.fingerprint || null,
      };
    }
    if (!best || v.errors.length < best.errors.length) best = v;
  }
  const reasons = best ? best.errors.join('; ') : 'AUTHORIZATION_MISSING: nenhum artefato (use --authorization ou AUTHORIZATION_PATH/DIR)';
  throw new Error(`AUTHORIZATION_STOP: live recusado sem autorização Governança+Cyber válida — ${reasons}`);
}

export function findAttestation({ attestations, publicKeyPem, serviceId, toCredential, consumer = null, version = null, custodian = null, strict = null }) {
  let best = null;
  for (const att of attestations || []) {
    const v = verifyAttestation(att, publicKeyPem, { serviceId, toCredential, consumer, version, custodian, strict });
    if (v.ok) return { attestation: att, summary: { actor: att.actor, at: att.at, serviceId: att.serviceId, fromCredential: att.fromCredential || null, toCredential: att.toCredential, step: att.step || null, consumer: att.consumer || null, version: att.version || null, custodian: att.custodian || null, decisionId: att.decisionId || null, workspaceId: att.workspaceId || null, repoId: att.repoId || null, repoFullName: att.repoFullName || null, branch: att.branch || null, credentialId: att.credentialId || null, installationId: att.installationId || null, providerAccountId: att.providerAccountId || null, providerAccountLogin: att.providerAccountLogin || null, providerAccountType: att.providerAccountType || null, repositorySelection: att.repositorySelection || null, repoAccess: att.repoAccess || null, previousCredentialId: att.previousCredentialId || null, repoIncluded: att.repoIncluded ?? null, recoveryControl: att.recoveryControl ?? null, expiresAt: att.expiresAt || null } };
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
