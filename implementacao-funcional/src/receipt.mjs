import { appendFileSync, existsSync, readFileSync } from 'node:fs';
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

export function appendReceipt(path, entry, env = process.env) {
  const existing = readReceipts(path);
  const prevHash = existing.length ? existing[existing.length - 1].hash : 'GENESIS';
  const record = redactObject({ ts: new Date().toISOString(), ...entry, prevHash }, env);
  record.hash = createHash('sha256').update(prevHash + canonical(record)).digest('hex');
  appendFileSync(path, `${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 });
  return record;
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
  return { ok: true, count: entries.length, lastHash: prevHash };
}
