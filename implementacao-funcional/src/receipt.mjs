import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync, writeSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { redactObject } from './redact.mjs';

// Recibo JSONL append-only com hash encadeado (prevHash). Sem segredos:
// todo registro passa por redactObject antes de gravar/hashear.
export function canonical(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonical).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(',')}}`;
}

export function readReceipts(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));
}

// Âncora externa ao arquivo de recibos: {count,lastHash} gravada
// atomicamente (tmp+rename+fsync) a cada append. Truncar/recriar o
// JSONL sem a âncora é detectado; âncora deve ser copiada para fora
// (PR/issue) pelo operador — `receipt --anchor` imprime o valor.
export function anchorPath(path) { return `${path}.anchor.json`; }
export function readAnchor(path) {
  const ap = anchorPath(path);
  if (!existsSync(ap)) return null;
  return JSON.parse(readFileSync(ap, 'utf8'));
}

// Âncora EXTERNA (convergência VKB/Cyber #5): journal em diretório
// separado sob custodiante independente (EVIDENCE_ANCHOR_DIR), um
// arquivo por recibo nomeado pelo hash do caminho absoluto. A âncora
// local (mesmo domínio do JSONL) não basta para live.
export function externalAnchorPath(path, dir) {
  if (!dir) return null;
  const name = createHash('sha256').update(resolve(path)).digest('hex');
  return join(dir, `${name}.anchor.json`);
}
export function readExternalAnchor(path, dir) {
  const ap = externalAnchorPath(path, dir);
  if (!ap || !existsSync(ap)) return null;
  return JSON.parse(readFileSync(ap, 'utf8'));
}
function writeAnchorFile(ap, payload) {
  const tmp = `${ap}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
  const fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, ap);
}
function assertAnchorMatches(anchor, existing, label) {
  if (existing.length < anchor.count) {
    throw new Error(`RECEIPT_TRUNCATED: recibo tem ${existing.length} linhas, ${label} registra ${anchor.count}. Recriação/truncamento recusado.`);
  }
  if (anchor.count > 0 && existing[anchor.count - 1]?.hash !== anchor.lastHash) {
    throw new Error(`RECEIPT_ANCHOR_MISMATCH: hash na posição da ${label} diverge (histórico reescrito).`);
  }
}
// Gate pré-efeito: âncora externa verificada, fail-closed se ausente.
// Genesis só com recibo vazio + decisão autorizada; recibo não-vazio
// sem âncora externa = perda simultânea recusada, nunca genesis novo
// disfarçado de continuidade.
export function assertExternalAnchor(path, { dir = '', genesisDecisionId = '' } = {}) {
  if (!dir) throw new Error('RECEIPT_EXTERNAL_ANCHOR_MISSING: EVIDENCE_ANCHOR_DIR (journal sob custodiante independente) não configurado; live recusado.');
  const existing = readReceipts(path);
  const anchor = readExternalAnchor(path, dir);
  if (!anchor) {
    if (existing.length > 0) throw new Error(`RECEIPT_EXTERNAL_ANCHOR_MISSING: recibo tem ${existing.length} linhas mas a âncora externa sumiu (perda ou journal não inicializado). STOP.`);
    if (!genesisDecisionId) throw new Error('RECEIPT_GENESIS_UNAUTHORIZED: journal externo sem genesis autorizado (EVIDENCE_GENESIS_DECISION_ID). STOP.');
    mkdirSync(dir, { recursive: true });
    const genesis = { count: 0, lastHash: 'GENESIS', genesisDecisionId, receiptPathHash: createHash('sha256').update(resolve(path)).digest('hex'), anchoredAt: new Date().toISOString() };
    writeAnchorFile(externalAnchorPath(path, dir), genesis);
    return genesis;
  }
  assertAnchorMatches(anchor, existing, 'âncora externa');
  return anchor;
}
function nonceUsed(existing, nonce) {
  return existing.some((r) => r.authorization?.nonce === nonce || r.reservedNonce === nonce
    || Object.values(r.authorizations || {}).some((a) => a?.nonce === nonce));
}

function writeAnchor(path, count, lastHash) {
  const ap = anchorPath(path);
  const tmp = `${ap}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify({ count, lastHash, anchoredAt: new Date().toISOString() })}\n`, { mode: 0o600 });
  const fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, ap);
}
function assertNotTruncated(path, existing) {
  const anchor = readAnchor(path);
  if (!anchor) return;
  if (existing.length < anchor.count) {
    throw new Error(`RECEIPT_TRUNCATED: recibo tem ${existing.length} linhas, âncora registra ${anchor.count}. Recriação/truncamento recusado.`);
  }
  if (anchor.count > 0 && existing[anchor.count - 1]?.hash !== anchor.lastHash) {
    throw new Error('RECEIPT_ANCHOR_MISMATCH: hash na posição da âncora diverge (histórico reescrito).');
  }
}
// Lock exclusivo (O_EXCL) ao redor do append: dois processos não
// intercalam linhas nem leem prevHash velho.
function withLock(path, fn) {
  const lock = `${path}.lock`;
  let fd = null;
  for (let i = 0; i < 250 && fd === null; i++) {
    try { fd = openSync(lock, 'wx', 0o600); } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const until = Date.now() + 20; while (Date.now() < until) { /* espera curta */ }
    }
  }
  if (fd === null) throw new Error(`RECEIPT_LOCKED: ${lock} ocupado; outro processo gravando recibo.`);
  try { return fn(); } finally { closeSync(fd); try { unlinkSync(lock); } catch { /* já removido */ } }
}

// opts: { externalAnchorDir, genesisDecisionId, requireExternalAnchor,
// reserveNonce } — live exige âncora externa + reserva transacional do
// nonce sob o MESMO lock do append (verificação+reserva atômicas).
export function appendReceipt(path, entry, env = process.env, opts = {}) {
  return withLock(path, () => {
    const existing = readReceipts(path);
    assertNotTruncated(path, existing);
    let external = null;
    if (opts.requireExternalAnchor) {
      external = assertExternalAnchor(path, { dir: opts.externalAnchorDir || '', genesisDecisionId: opts.genesisDecisionId || '' });
      assertAnchorMatches(external, existing, 'âncora externa');
    }
    if (opts.reserveNonce && nonceUsed(existing, opts.reserveNonce)) {
      throw new Error(`AUTHORIZATION_NONCE_REPLAY: nonce ${opts.reserveNonce} já reservado/consumido (reserva transacional). STOP sem efeito.`);
    }
    const prevHash = existing.length ? existing[existing.length - 1].hash : 'GENESIS';
    const record = redactObject({ ts: new Date().toISOString(), ...entry, ...(opts.reserveNonce ? { reservedNonce: opts.reserveNonce } : {}), prevHash }, env);
    record.hash = createHash('sha256').update(prevHash + canonical(record)).digest('hex');
    const fd = openSync(path, 'a', 0o600);
    try { writeSync(fd, `${JSON.stringify(record)}
`); fsyncSync(fd); } finally { closeSync(fd); }
    writeAnchor(path, existing.length + 1, record.hash);
    if (external) {
      writeAnchorFile(externalAnchorPath(path, opts.externalAnchorDir), { ...external, count: existing.length + 1, lastHash: record.hash, anchoredAt: new Date().toISOString() });
    }
    return record;
  });
}

// Reserva atômica intent+nonce ANTES de qualquer efeito (inclusive
// passo humano Dashboard e POST do broker).
export function reserveIntent(path, entry, env, opts = {}) {
  if (!opts.reserveNonce) throw new Error('RESERVE_NONCE_MISSING: intent sem nonce da autorização.');
  return appendReceipt(path, { ...entry, result: entry.result || 'intent' }, env, { ...opts, requireExternalAnchor: true });
}

export function verifyReceipts(path, opts = {}) {
  const entries = readReceipts(path);
  let prevHash = 'GENESIS';
  for (let i = 0; i < entries.length; i++) {
    const { hash, ...rest } = entries[i];
    if (rest.prevHash !== prevHash) {
      return { ok: false, count: entries.length, error: `linha ${i + 1}: prevHash não encadeia` };
    }
    const expected = createHash('sha256').update(prevHash + canonical(rest)).digest('hex');
    if (expected !== hash) {
      return { ok: false, count: entries.length, error: `linha ${i + 1}: hash divergente (adulterado?)` };
    }
    prevHash = hash;
  }
  const anchor = readAnchor(path);
  if (anchor) {
    if (entries.length < anchor.count) return { ok: false, count: entries.length, anchor, error: `truncado: ${entries.length} linhas < âncora ${anchor.count}` };
    if (anchor.count > 0 && entries[anchor.count - 1]?.hash !== anchor.lastHash) return { ok: false, count: entries.length, anchor, error: 'hash na posição da âncora diverge (histórico reescrito)' };
  }
  let externalAnchor = null;
  if (opts.externalAnchorDir || opts.requireExternalAnchor) {
    externalAnchor = readExternalAnchor(path, opts.externalAnchorDir || '');
    if (!externalAnchor) return { ok: false, count: entries.length, anchor, externalAnchor, error: 'âncora externa ausente (journal do custodiante não inicializado ou perdido)' };
    if (entries.length < externalAnchor.count) return { ok: false, count: entries.length, anchor, externalAnchor, error: `truncado vs âncora externa: ${entries.length} < ${externalAnchor.count}` };
    if (externalAnchor.count > 0 && entries[externalAnchor.count - 1]?.hash !== externalAnchor.lastHash) return { ok: false, count: entries.length, anchor, externalAnchor, error: 'hash diverge da âncora externa (histórico reescrito)' };
  }
  return { ok: true, count: entries.length, lastHash: prevHash, anchor, externalAnchor };
}
