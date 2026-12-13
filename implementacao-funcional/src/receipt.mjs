import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync, writeSync } from 'node:fs';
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
  for (let i = 0; i < 100 && fd === null; i++) {
    try { fd = openSync(lock, 'wx', 0o600); } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const until = Date.now() + 20; while (Date.now() < until) { /* espera curta */ }
    }
  }
  if (fd === null) throw new Error(`RECEIPT_LOCKED: ${lock} ocupado; outro processo gravando recibo.`);
  try { return fn(); } finally { closeSync(fd); try { unlinkSync(lock); } catch { /* já removido */ } }
}

export function appendReceipt(path, entry, env = process.env) {
  return withLock(path, () => {
    const existing = readReceipts(path);
    assertNotTruncated(path, existing);
    const prevHash = existing.length ? existing[existing.length - 1].hash : 'GENESIS';
    const record = redactObject({ ts: new Date().toISOString(), ...entry, prevHash }, env);
    record.hash = createHash('sha256').update(prevHash + canonical(record)).digest('hex');
    const fd = openSync(path, 'a', 0o600);
    try { writeSync(fd, `${JSON.stringify(record)}\n`); fsyncSync(fd); } finally { closeSync(fd); }
    writeAnchor(path, existing.length + 1, record.hash);
    return record;
  });
}

export function verifyReceipts(path) {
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
  return { ok: true, count: entries.length, lastHash: prevHash, anchor };
}
