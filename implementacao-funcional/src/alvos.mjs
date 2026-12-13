import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertNoSecretsInConfig } from './config.mjs';
import { normalizeRepo } from './render.mjs';

// Allowlist nominal dos 16 serviços (alvos-16.json, fonte PR #524
// checkpoint 7663811924). Live SÓ para serviço desta lista, com id
// conferindo. Repo/branch ALVO não estão na lista: só entram via
// autorização assinada (src/authorization.mjs) — args de CLI sozinhos
// não sobrescrevem a allowlist.
export const ALVOS16_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', 'alvos-16.json');

export function validateAlvos16(data) {
  const errors = [];
  if (!data || !Array.isArray(data.services)) return { ok: false, errors: ['services ausente/não-array'] };
  if (data.services.length !== 16) errors.push(`esperados 16 serviços, encontrados ${data.services.length}`);
  const ids = new Set(); const names = new Set(); let pilots = 0;
  for (const [i, s] of data.services.entries()) {
    const at = `services[${i}] (${s?.name || '?'})`;
    if (!s.name || typeof s.name !== 'string') errors.push(`${at}: name ausente`);
    if (names.has(s.name)) errors.push(`${at}: name duplicado`); names.add(s.name);
    if (!/^srv-[a-z0-9]+$/.test(s.id || '')) errors.push(`${at}: id fora do padrão srv-*`);
    if (ids.has(s.id)) errors.push(`${at}: id duplicado`); ids.add(s.id);
    if (!/^[^/\s]+\/[^/\s]+$/.test(s.originRepo || '')) errors.push(`${at}: originRepo deve ser owner/repo`);
    if (s.originBranch !== null && typeof s.originBranch !== 'string') errors.push(`${at}: originBranch deve ser string ou null (ausente na fonte)`);
    if (s.gitCredentialsAtual !== 'vkb-lab') errors.push(`${at}: gitCredentialsAtual baseline deve ser vkb-lab`);
    if (s.papel !== null && typeof s.papel !== 'string') errors.push(`${at}: papel deve ser string (publicado) ou null`);
    if (s.pilotU2) pilots++;
  }
  if (pilots !== 1) errors.push(`esperado exatamente 1 piloto U2 marcado, encontrados ${pilots}`);
  return { ok: errors.length === 0, errors };
}

export function loadAlvos16(path = ALVOS16_PATH) {
  const data = JSON.parse(readFileSync(path, 'utf8'));
  assertNoSecretsInConfig(data);
  const v = validateAlvos16(data);
  if (!v.ok) throw new Error(`ALVOS16_INVALID: ${v.errors.join('; ')}`);
  return data;
}

export function findAllowlisted(alvos, ref) {
  return alvos.services.find((s) => s.name === ref || s.id === ref) || null;
}

// Gate live: serviço resolvido no Render tem de ser o da allowlist
// (nome E id conferem). Retorna a entrada ou lança STOP.
export function assertAllowlisted(alvos, service) {
  const entry = alvos.services.find((s) => s.id === service.id);
  if (!entry) {
    throw new Error(`ALLOWLIST_STOP: serviço ${service.name} (${service.id}) não está na allowlist dos 16 (alvos-16.json). Live recusado.`);
  }
  if (entry.name !== service.name) {
    throw new Error(`ALLOWLIST_STOP: id ${service.id} é "${entry.name}" na allowlist, mas o Render retornou "${service.name}". Live recusado.`);
  }
  return entry;
}

// Diff config (allowlist ou config do operador) × inventário Render.
export function diffTargetsVsInventory(targets, inventoryServices) {
  const byId = new Map(inventoryServices.map((s) => [s.id, s]));
  const byName = new Map(inventoryServices.map((s) => [s.name, s]));
  const matched = []; const missing = []; const divergences = [];
  const seen = new Set();
  for (const t of targets) {
    const inv = (t.id && byId.get(t.id)) || byName.get(t.name) || null;
    if (!inv) { missing.push({ name: t.name, id: t.id || null }); continue; }
    seen.add(inv.id);
    const diffs = [];
    if (t.id && inv.id !== t.id) diffs.push(`id: config ${t.id} × inventário ${inv.id}`);
    const expectedRepo = t.originRepo ? `https://github.com/${t.originRepo}` : t.repo;
    if (expectedRepo && normalizeRepo(inv.repo) !== normalizeRepo(expectedRepo)) {
      diffs.push(`repo: baseline ${expectedRepo} × atual ${inv.repo}`);
    }
    const expectedBranch = t.originBranch ?? t.branch ?? null;
    if (expectedBranch && inv.branch !== expectedBranch) {
      diffs.push(`branch: baseline ${expectedBranch} × atual ${inv.branch}`);
    }
    matched.push({ name: t.name, id: inv.id });
    if (diffs.length) divergences.push({ name: t.name, id: inv.id, diffs });
  }
  const extra = inventoryServices.filter((s) => !seen.has(s.id)).map((s) => ({ name: s.name, id: s.id }));
  return { matched, missing, extra, divergences };
}
