// Delta 7672460257 — vínculo executável da autorização, sem Render/live.
// Amarra, num único hash verificável offline: decisão, identidade,
// SHA alvo, snapshot anterior, executor, nonce, manifesto SHA-256 do
// pacote, fingerprint da raiz de confiança pinada e âncora do journal
// externo (custodiante independente). Qualquer divergência = STOP
// fail-closed. A reserva do nonce é transacional no journal externo
// (reserveIntent) ANTES de qualquer efeito; replay é recusado.
// Este módulo NÃO autoriza live por si: sem autorização nominal
// Governança + contra-assinatura Cyber/parecer pinado, nada passa.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { canonical, reserveIntent, verifyReceipts, readExternalAnchor } from './receipt.mjs';
import { verifyAuthorization } from './authorization.mjs';

export const DELTA_ID = '7672460257';
const HEX64 = /^[0-9a-f]{64}$/i;
export const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
export const digestObject = (obj) => sha256Hex(canonical(obj));

// Manifesto SHA-256 do pacote: linhas "<sha256>  <caminho relativo>",
// ordenadas, sem o próprio manifesto. Verificação exige conjunto
// EXATO: arquivo a mais, a menos ou adulterado reprova.
export function listPackageFiles(root, { exclude = ['MANIFESTO.sha256'] } = {}) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else {
        const rel = relative(root, full).split(sep).join('/');
        if (!exclude.includes(rel)) out.push(rel);
      }
    }
  };
  walk(root);
  return out.sort();
}
export function buildManifest(root, opts = {}) {
  const files = listPackageFiles(root, opts);
  const lines = files.map((rel) => `${sha256Hex(readFileSync(join(root, rel)))}  ${rel}`);
  const text = `${lines.join('\n')}\n`;
  return { files, text, sha256: sha256Hex(text) };
}
export function verifyManifest(root, manifestText, opts = {}) {
  const errors = [];
  const declared = new Map();
  for (const line of String(manifestText).split('\n').filter((l) => l.trim())) {
    const m = line.match(/^([0-9a-f]{64})  (.+)$/i);
    if (!m) { errors.push(`MANIFEST_LINE_INVALID: ${line}`); continue; }
    if (m[2].includes('..') || m[2].startsWith('/')) errors.push(`MANIFEST_PATH_UNSAFE: ${m[2]}`);
    if (declared.has(m[2])) errors.push(`MANIFEST_DUPLICATE: ${m[2]}`);
    declared.set(m[2], m[1].toLowerCase());
  }
  const actual = listPackageFiles(root, opts);
  for (const rel of actual) if (!declared.has(rel)) errors.push(`MANIFEST_MISSING: ${rel} não declarado`);
  for (const rel of declared.keys()) if (!actual.includes(rel)) errors.push(`MANIFEST_EXTRA: ${rel} declarado mas ausente`);
  for (const rel of actual) {
    if (declared.has(rel) && sha256Hex(readFileSync(join(root, rel))) !== declared.get(rel)) {
      errors.push(`MANIFEST_MISMATCH: ${rel} adulterado`);
    }
  }
  return { ok: errors.length === 0, errors, files: actual, sha256: sha256Hex(String(manifestText)) };
}

// Snapshot anterior sanitizado: campos mínimos obrigatórios; o digest
// entra no vínculo (trocar snapshot depois da assinatura reprova).
export const SNAPSHOT_FIELDS = ['deployId', 'commitId', 'repo', 'branch', 'autoDeployTrigger', 'previousCredentialId'];
export function snapshotDigest(snapshot) {
  const missing = SNAPSHOT_FIELDS.filter((k) => snapshot?.[k] == null || snapshot[k] === '');
  if (missing.length) throw new Error(`SNAPSHOT_INCOMPLETE: campos ausentes ${missing.join(', ')}`);
  const picked = Object.fromEntries(SNAPSHOT_FIELDS.map((k) => [k, snapshot[k]]));
  return digestObject(picked);
}

// Registro de vínculo (delta). Todos os campos obrigatórios.
export function buildBinding({ decisionId, identity, sha, snapshot, executor, nonce, manifestSha256, trustRootFingerprint, journalAnchor = null, deltaId = DELTA_ID }) {
  const body = {
    deltaId, decisionId,
    identity: identity ? { appId: Number(identity.appId), installationId: Number(identity.installationId), accountLogin: String(identity.accountLogin || '') } : null,
    sha: sha || null,
    snapshotSha256: snapshot ? snapshotDigest(snapshot) : null,
    executor: executor || null, nonce: nonce || null,
    manifestSha256: manifestSha256 || null,
    trustRootFingerprint: trustRootFingerprint || null,
    journalAnchor: journalAnchor ? { count: journalAnchor.count, lastHash: journalAnchor.lastHash, genesisDecisionId: journalAnchor.genesisDecisionId || null } : null,
  };
  return { ...body, bindingHash: digestObject(body) };
}

export function verifyBinding(binding, expected = {}) {
  const errors = [];
  if (!binding) return { ok: false, errors: ['BINDING_MISSING'] };
  const { bindingHash, ...body } = binding;
  if (!bindingHash || digestObject(body) !== bindingHash) errors.push('BINDING_HASH_MISMATCH: vínculo adulterado');
  for (const k of ['decisionId', 'sha', 'snapshotSha256', 'executor', 'nonce', 'manifestSha256', 'trustRootFingerprint']) {
    if (!binding[k]) errors.push(`BINDING_INCOMPLETE: ${k} ausente`);
  }
  if (!binding.identity?.appId || !binding.identity?.installationId || !binding.identity?.accountLogin) {
    errors.push('BINDING_INCOMPLETE: identidade (appId/installationId/accountLogin) ausente');
  }
  for (const k of ['snapshotSha256', 'manifestSha256', 'trustRootFingerprint']) {
    if (binding[k] && !HEX64.test(binding[k])) errors.push(`BINDING_INVALID: ${k} não é SHA-256`);
  }
  const eq = (label, a, b) => { if (b != null && String(a ?? '') !== String(b)) errors.push(`BINDING_DIVERGENT: ${label} ${a ?? '(ausente)'} ≠ ${b}`); };
  eq('decisionId', binding.decisionId, expected.decisionId);
  eq('sha', binding.sha, expected.sha);
  eq('executor', binding.executor, expected.executor);
  eq('nonce', binding.nonce, expected.nonce);
  eq('manifestSha256', binding.manifestSha256, expected.manifestSha256);
  eq('trustRootFingerprint', binding.trustRootFingerprint, expected.trustRootFingerprint);
  if (expected.snapshot) {
    try { eq('snapshotSha256', binding.snapshotSha256, snapshotDigest(expected.snapshot)); }
    catch (e) { errors.push(e.message); }
  }
  if (expected.identity) {
    eq('identity.appId', binding.identity?.appId, Number(expected.identity.appId));
    eq('identity.installationId', binding.identity?.installationId, Number(expected.identity.installationId));
    if (String(binding.identity?.accountLogin || '').toLowerCase() !== String(expected.identity.accountLogin || '').toLowerCase()) {
      errors.push('BINDING_DIVERGENT: identity.accountLogin diverge');
    }
  }
  if (expected.journalAnchor) {
    eq('journalAnchor.count', binding.journalAnchor?.count, expected.journalAnchor.count);
    eq('journalAnchor.lastHash', binding.journalAnchor?.lastHash, expected.journalAnchor.lastHash);
    eq('journalAnchor.genesisDecisionId', binding.journalAnchor?.genesisDecisionId, expected.journalAnchor.genesisDecisionId);
  }
  return { ok: errors.length === 0, errors };
}

// Fluxo completo offline (sem Render): verifica autorização assinada
// (Governança + Cyber via raiz pinada) com vínculo a snapshot e
// manifesto, reserva nonce+intent no journal externo independente e
// devolve a evidência (binding + âncora + verificação da cadeia).
// Replay do mesmo nonce é recusado pela reserva transacional.
export function reserveAuthorizationBinding({
  artifact, governancePublicKey, trustRoot, snapshot, manifestSha256,
  receiptPath, journalDir, genesisDecisionId, env = process.env,
  action = null, serviceId = null, workspaceId = null, identity = null,
  sha = null, executor = null, now = new Date(),
}) {
  if (!trustRoot?.fingerprint) throw new Error('BINDING_STOP: raiz de confiança pinada ausente (fingerprint obrigatório).');
  if (!journalDir) throw new Error('BINDING_STOP: journal externo independente ausente (EVIDENCE_ANCHOR_DIR).');
  if (!manifestSha256 || !HEX64.test(manifestSha256)) throw new Error('BINDING_STOP: manifesto SHA-256 ausente/inválido.');
  const snapDigest = snapshotDigest(snapshot);
  const v = verifyAuthorization(artifact, governancePublicKey, {
    action, serviceId, workspaceId, identity, sha, trustRoot, executor, now,
    snapshotSha256: snapDigest, manifestSha256,
  });
  if (!v.ok) throw new Error(`BINDING_STOP: autorização recusada — ${v.errors.join('; ')}`);
  const anchorBefore = readExternalAnchor(receiptPath, journalDir);
  const binding = buildBinding({
    decisionId: artifact.decisionId, identity: artifact.identity, sha: artifact.to?.sha || sha,
    snapshot, executor: artifact.executor || executor, nonce: artifact.nonce,
    manifestSha256, trustRootFingerprint: trustRoot.fingerprint,
    journalAnchor: anchorBefore || { count: 0, lastHash: 'GENESIS', genesisDecisionId },
  });
  const bv = verifyBinding(binding, { decisionId: artifact.decisionId, identity, sha, snapshot, executor, nonce: artifact.nonce, manifestSha256, trustRootFingerprint: trustRoot.fingerprint });
  if (!bv.ok) throw new Error(`BINDING_STOP: ${bv.errors.join('; ')}`);
  const record = reserveIntent(receiptPath, {
    command: 'authorize-binding', deltaId: DELTA_ID, result: 'intent',
    authorization: { decisionId: artifact.decisionId, action: artifact.action, serviceId: artifact.serviceId, nonce: artifact.nonce },
    binding,
  }, env, { externalAnchorDir: journalDir, genesisDecisionId, reserveNonce: artifact.nonce });
  const chain = verifyReceipts(receiptPath, { externalAnchorDir: journalDir, requireExternalAnchor: true });
  if (!chain.ok) throw new Error(`BINDING_STOP: cadeia/journal não verificam após reserva — ${chain.error}`);
  return {
    ok: true, deltaId: DELTA_ID, binding, receiptHash: record.hash,
    journalAnchor: chain.externalAnchor, chain: { count: chain.count, lastHash: chain.lastHash },
    liveAuthorized: false,
    note: 'Reserva de nonce + vínculo provados offline. Live continua NO-GO sem autorização nominal e execução autorizada; nenhum Render tocado.',
  };
}

export function manifestFileSha256(root) {
  const p = join(root, 'MANIFESTO.sha256');
  if (!existsSync(p)) throw new Error('MANIFEST_MISSING: MANIFESTO.sha256 ausente');
  return sha256Hex(readFileSync(p));
}
export { resolve as _resolve };
