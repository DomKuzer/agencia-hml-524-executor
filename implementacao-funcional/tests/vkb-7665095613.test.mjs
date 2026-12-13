// Regressões dos cinco impedimentos do VKB, checkpoint 7665095613
// (revisão estática 33833048). Cada teste falharia na base revisada.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startMock, runCli, PILOT_ID, BROKER_ID } from './mock.mjs';
import { verifyAuthorization } from '../src/authorization.mjs';
import { qualify16 } from '../src/git-credentials.mjs';
import { loadAlvos16 } from '../src/alvos.mjs';
import { appendReceipt, verifyReceipts, readAnchor } from '../src/receipt.mjs';
import { brokerHealth } from '../src/broker.mjs';
import { envConfig } from '../src/config.mjs';
import { HttpClient } from '../src/http.mjs';

const TARGET_REPO = 'https://github.com/kaizen-OS/kaizen-prisma';
const PILOT = 'kaizen-krepair-r2-hml-preview';
const tmpReceipt = () => join(mkdtempSync(join(tmpdir(), 'agk-vkb-')), 'recibos.jsonl');
const liveArgs = (receipt, extra = []) => [
  'rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main',
  '--live', '--confirm', PILOT, '--poll-ms', '10', '--receipt', receipt, ...extra,
];

// #1 Git Credentials: qualificação 16 serviços / 5 repos + alternativa
test('VKB1 qualify: matriz 16 serviços, 5 repos, bloqueios e alternativa image-backed', async () => {
  const q = qualify16(loadAlvos16());
  assert.equal(q.totals.services, 16);
  assert.equal(q.totals.repos, 5);
  assert.equal(q.totals.rebindDone, 0);
  assert.ok(q.rows.every((r) => r.qualified === false && r.blockers.length >= 2));
  assert.match(q.mechanism.editSource, /NÃO troca Git Credentials/);
  assert.ok(q.mechanism.alternativeImageBacked.impact && q.mechanism.alternativeImageBacked.cost
    && q.mechanism.alternativeImageBacked.recovery);
  const mock = await startMock();
  try {
    const r = await runCli(['credentials', 'qualify'], mock.env);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(JSON.parse(r.stdout).totals.services, 16);
    assert.equal(mock.writes().length, 0);
  } finally { await mock.close(); }
});

// #2 Autorização vinculada workspace/identidade/SHA, fail-closed
test('VKB2 autorização sem workspace/identidade/SHA ou divergente é recusada', async () => {
  const mock = await startMock();
  try {
    const pub = readFileSync(mock.env.GOVERNANCE_PUBLIC_KEY_PATH, 'utf8');
    const base = {
      decisionId: 'DEC-VKB2', action: 'rebind', serviceId: PILOT_ID,
      from: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main' },
      to: { repo: TARGET_REPO, branch: 'main', gitCredentials: 'kaizen-OS', sha: 'def456newcommit' },
      deploy: true, revoke: false,
    };
    const scope = {
      action: 'rebind', serviceId: PILOT_ID, from: base.from, to: base.to, deploy: true,
      workspaceId: 'tea-mock', identity: { appId: 999, installationId: 4242, accountLogin: 'kaizen-OS' },
      sha: 'def456newcommit',
    };
    const unbound = mock.signAuthorization(base);
    const v1 = verifyAuthorization(unbound, pub, scope);
    assert.equal(v1.ok, false);
    assert.match(v1.errors.join(), /AUTHORIZATION_WORKSPACE/);
    assert.match(v1.errors.join(), /AUTHORIZATION_IDENTITY/);
    const bound = mock.signAuthorization({ ...base, workspaceId: 'tea-mock', identity: scope.identity });
    assert.equal(verifyAuthorization(bound, pub, scope).ok, true);
    const wrongSha = mock.signAuthorization({ ...base, workspaceId: 'tea-mock', identity: scope.identity, to: { ...base.to, sha: 'outro-sha' } });
    assert.match(verifyAuthorization(wrongSha, pub, { ...scope, to: { ...base.to, sha: 'outro-sha' } }).errors.join(), /AUTHORIZATION_SHA/);
    // Live: --confirm correto do executor, sem autorização vinculada = STOP sem PATCH
    const env = { ...mock.env }; delete env.AUTHORIZATION_DIR;
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /AUTHORIZATION_STOP/);
    assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 0);
  } finally { await mock.close(); }
});

// #3 Efeito incerto: timeout de deploy = STOP sem nova mutação + reconcile
test('VKB3 timeout de deploy: uncertain, nenhum rollback mutante, intent durável, reconcile lê', async () => {
  const mock = await startMock({ deployStatus: 'build_in_progress' });
  try {
    const receipt = tmpReceipt();
    const r = await runCli(liveArgs(receipt, ['--deploy', '--timeout-ms', '120']), mock.env);
    assert.equal(r.status, 1);
    const out = JSON.parse(r.stdout);
    assert.equal(out.result, 'uncertain');
    assert.equal(out.rollback.uncertain, true);
    // Serviço permanece no alvo: nenhuma mutação de rollback após incerteza
    assert.equal(mock.state.service.repo, TARGET_REPO);
    assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 1, 'só o PATCH inicial');
    const lines = readFileSync(receipt, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines[0].result, 'intent');
    assert.equal(lines[0].previousCommit, 'abc123oldcommit');
    assert.equal(lines.at(-1).result, 'uncertain');
    const rec = await runCli(['reconcile', '--service', PILOT, '--receipt', receipt], mock.env);
    assert.equal(rec.status, 0, rec.stderr);
    const recOut = JSON.parse(rec.stdout);
    assert.equal(recOut.mode, 'read-only');
    assert.equal(recOut.atTarget, true);
    assert.equal(recOut.lastResult, 'uncertain');
  } finally { await mock.close(); }
});

test('VKB3 deploy forward e rollback fixam SHA (commitId), nunca branch latest', async () => {
  const mock = await startMock({ brokerNewHealthOk: false });
  try {
    // health falhando após deploy live força rollback com deploy fixado
    const r = await runCli(liveArgs(tmpReceipt(), ['--deploy', '--health', '--health-url', `${mock.base}/broker/new-health`]), mock.env);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const deployPosts = mock.state.requests.filter((q) => q.method === 'POST' && q.path.endsWith('/deploys'));
    assert.equal(deployPosts.length, 2);
    assert.equal(deployPosts[0].body.commitId, 'def456newcommit', 'forward fixado no SHA autorizado');
    assert.equal(deployPosts[1].body.commitId, 'abc123oldcommit', 'rollback fixado no SHA anterior capturado');
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma');
  } finally { await mock.close(); }
});

// #4 Broker: rotate+revoke proibido, health anônimo não revoga, proveniência
test('VKB4 broker: rotate+revoke juntos proibido; health anônimo e sem proveniência não revogam', async () => {
  const mock = await startMock({ brokerNewHealthAnonymous: true });
  try {
    const both = await runCli(['broker', '--rotate', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], mock.env);
    assert.equal(both.status, 1);
    assert.match(both.stderr, /rotate\+revoke na mesma execução é proibido/);
    assert.equal(mock.state.brokerRotated, false);
    // Health novo anônimo {ok:true} sem identidade: não verifica
    const cfg = envConfig(mock.env);
    const health = await brokerHealth(cfg, new HttpClient({ env: mock.env }), `${mock.base}/broker/new-health`,
      { consumer: 'kaizen-ci-broker', version: 'render-api-key-substitute', custodian: 'custodiante-mock' });
    assert.equal(health.ok, false);
    const env = { ...mock.env, BROKER_NEW_HEALTH_URL: `${mock.base}/broker/new-health` };
    const revoke = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], env);
    assert.equal(revoke.status, 1);
    assert.equal(mock.state.brokerRevoked, false);
    // Substituto funcional mas SEM recibo de proveniência: STOP
    const env2 = { ...mock.env, BROKER_SUBSTITUTE_RENDER_API_KEY: 'chave-substituta-vkb4' };
    delete env2.ATTESTATION_DIR;
    const noProv = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], env2);
    assert.equal(noProv.status, 1);
    assert.match(noProv.stderr, /proveniência/);
    assert.equal(mock.state.brokerRevoked, false);
  } finally { await mock.close(); }
});

// #5 Recibo ancorado + discover sem mint/health por padrão
test('VKB5 recibo: truncamento/recriação detectado pela âncora; append recusado', () => {
  const receipt = tmpReceipt();
  appendReceipt(receipt, { command: 'x', result: 'intent' }, {});
  appendReceipt(receipt, { command: 'x', result: 'ok' }, {});
  assert.equal(verifyReceipts(receipt).ok, true);
  assert.equal(readAnchor(receipt).count, 2);
  const lines = readFileSync(receipt, 'utf8').trim().split('\n');
  writeFileSync(receipt, `${lines[0]}\n`); // trunca
  const v = verifyReceipts(receipt);
  assert.equal(v.ok, false);
  assert.match(v.error, /truncado/);
  assert.throws(() => appendReceipt(receipt, { command: 'x', result: 'ok' }, {}), /RECEIPT_TRUNCATED/);
});

test('VKB5 discover padrão: nenhum POST (sem mint) e sem health', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env }; delete env.GITHUB_TOKEN;
    const r = await runCli(['discover', '--json'], env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(mock.writes().length, 0, 'discover padrão não pode mintar (POST)');
    assert.match(out.github.note, /mint não autorizado/);
    assert.ok(out.render.services.every((s) => s.health === null), 'health só com --health');
  } finally { await mock.close(); }
});
