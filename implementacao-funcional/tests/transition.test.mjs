import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startMock, runCli } from './mock.mjs';
import { verifyReceipts } from '../src/receipt.mjs';

const TARGET_REPO = 'https://github.com/kaizen-OS/kaizen-prisma';
const PILOT = 'kaizen-krepair-r2-hml-preview';
const tmpReceipt = () => join(mkdtempSync(join(tmpdir(), 'agk-')), 'recibos.jsonl');

test('discover: inventário GitHub + Render somente-leitura', async () => {
  const mock = await startMock();
  try {
    const r = await runCli(['discover', '--json', '--health'], mock.env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.github.repositories[0].fullName, 'kaizen-OS/kaizen-prisma');
    assert.equal(out.github.repositories[0].permissions.contents, true);
    const svc = out.render.services[0];
    assert.equal(svc.name, PILOT);
    assert.equal(svc.repo, 'https://github.com/vkb-lab/kaizen-prisma');
    assert.equal(svc.branch, 'main');
    assert.equal(svc.autoDeployTrigger, 'commit');
    assert.equal(svc.lastDeploy.commitId, 'abc123oldcommit');
    assert.equal(svc.health.ok, true);
    assert.equal(mock.writes().length, 0, 'discover não pode escrever');
    assert.ok(!r.stdout.includes('render-test-secret'), 'segredo não vaza');
    assert.ok(!r.stdout.includes('ghs_testsecret'), 'segredo não vaza');
  } finally { await mock.close(); }
});

test('rebind dry-run (padrão): mostra plano exato e NÃO escreve', async () => {
  const mock = await startMock();
  try {
    const receipt = tmpReceipt();
    const r = await runCli(['rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main', '--deploy', '--receipt', receipt], mock.env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.mode, 'dry-run');
    assert.equal(out.previous.repo, 'https://github.com/vkb-lab/kaizen-prisma');
    const patch = out.plan.find((p) => p.method === 'PATCH');
    assert.equal(patch.body.repo, TARGET_REPO);
    assert.equal(patch.body.autoDeployTrigger, 'off', 'autoDeploy off durante a transição');
    assert.ok(out.plan.some((p) => p.method === 'POST' && p.url.endsWith('/deploys')));
    assert.equal(mock.writes().length, 0, 'dry-run não pode escrever');
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma');
    assert.ok(!existsSync(receipt), 'dry-run não grava recibo');
  } finally { await mock.close(); }
});

test('rebind live completo: PATCH + readback + deploy + health + restaura autoDeploy + recibo', async () => {
  const mock = await startMock();
  try {
    const receipt = tmpReceipt();
    const r = await runCli([
      'rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main',
      '--deploy', '--health', '--verify-github', '--live', '--confirm', PILOT,
      '--poll-ms', '10', '--receipt', receipt,
    ], mock.env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const out = JSON.parse(r.stdout);
    assert.equal(out.result, 'ok');
    assert.equal(mock.state.service.repo, TARGET_REPO);
    assert.equal(mock.state.service.branch, 'main');
    assert.equal(mock.state.service.autoDeployTrigger, 'commit', 'autoDeploy anterior restaurado');
    assert.ok(out.steps.some((s) => s.step === 'readback' && s.ok));
    assert.ok(out.steps.some((s) => s.step === 'deploy' && s.status === 'live'));
    assert.ok(out.steps.some((s) => s.step === 'health' && s.ok));
    const patches = mock.writes().filter((w) => w.method === 'PATCH');
    assert.equal(patches[0].body.autoDeployTrigger, 'off');
    assert.equal(patches[0].auth, 'Bearer render-test-secret-key-123');
    // recibo íntegro e sem segredo
    const verification = verifyReceipts(receipt);
    assert.deepEqual({ ok: verification.ok, count: verification.count }, { ok: true, count: 2 }, 'intent durável + resultado (VKB #3)');
    const raw = readFileSync(receipt, 'utf8');
    assert.ok(!raw.includes('render-test-secret') && !raw.includes('ghs_testsecret'));
  } finally { await mock.close(); }
});

test('divergência no readback → STOP + rollback verificado', async () => {
  const mock = await startMock({ readbackDivergence: true });
  try {
    const receipt = tmpReceipt();
    const r = await runCli([
      'rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main',
      '--live', '--confirm', PILOT, '--poll-ms', '10', '--receipt', receipt,
    ], mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /STOP/);
    assert.match(r.stderr, /rollback verificado/);
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma', 'origem restaurada');
    assert.equal(mock.state.service.branch, 'main');
    assert.equal(mock.state.service.autoDeployTrigger, 'commit');
    const out = JSON.parse(r.stdout);
    assert.equal(out.result, 'rolled-back');
    assert.equal(verifyReceipts(receipt).ok, true);
  } finally { await mock.close(); }
});

test('deploy falhando → rollback para a origem anterior', async () => {
  const mock = await startMock({ deployStatus: 'build_failed' });
  try {
    const receipt = tmpReceipt();
    const r = await runCli([
      'rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main',
      '--deploy', '--live', '--confirm', PILOT, '--poll-ms', '10', '--receipt', receipt,
    ], mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /build_failed/);
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma');
    assert.equal(mock.state.service.autoDeployTrigger, 'commit');
    assert.equal(JSON.parse(r.stdout).result, 'rolled-back');
  } finally { await mock.close(); }
});

test('recusa identidade pessoal e Luciana como automação', async () => {
  const mock = await startMock();
  try {
    for (const extra of [
      { GITHUB_IDENTITY_TYPE: 'user' },
      { GITHUB_IDENTITY_LOGIN: 'luciana-kuzer' },
      { GITHUB_IDENTITY_TYPE: 'app', GITHUB_IDENTITY_LOGIN: 'Luciana' },
    ]) {
      const r = await runCli(
        ['rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main', '--live', '--confirm', PILOT],
        { ...mock.env, ...extra },
      );
      assert.equal(r.status, 1, JSON.stringify(extra));
      assert.match(r.stderr, /PERSONAL_IDENTITY_AS_AUTOMATION/);
    }
    assert.equal(mock.writes().length, 0);
  } finally { await mock.close(); }
});

test('recusa live sem confirmação digitada do nome do serviço', async () => {
  const mock = await startMock();
  try {
    const noConfirm = await runCli(['rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main', '--live'], mock.env);
    assert.equal(noConfirm.status, 1);
    assert.match(noConfirm.stderr, /CONFIRMATION_REQUIRED/);
    const wrongConfirm = await runCli(
      ['rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main', '--live', '--confirm', 'outro-servico'],
      mock.env,
    );
    assert.equal(wrongConfirm.status, 1);
    assert.match(wrongConfirm.stderr, /CONFIRMATION_REQUIRED/);
    assert.equal(mock.writes().length, 0, 'sem confirmação, nenhuma escrita');
  } finally { await mock.close(); }
});

test('broker: sem substituto verificado recusa revogar (EARLY_REVOCATION)', async () => {
  const mock = await startMock();
  try {
    const r = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /EARLY_REVOCATION/);
    assert.equal(mock.state.brokerRevoked, false);
  } finally { await mock.close(); }
});

test('broker: rotação verifica substituto antes; revogação separada depois', async () => {
  const mock = await startMock();
  try {
    const receipt = tmpReceipt();
    // Convergência Cyber #4: health MOCK não autoriza live; substituto
    // funcional (nova chave lê workspace exato) é o caminho do teste.
    const envSub = { ...mock.env, BROKER_SUBSTITUTE_RENDER_API_KEY: 'nova-chave-substituta' };
    const rotate = await runCli(['broker', '--rotate', '--live', '--confirm', 'broker', '--receipt', receipt], envSub);
    assert.equal(rotate.status, 0, rotate.stderr);
    assert.equal(JSON.parse(rotate.stdout).substituteVerified, true);
    assert.equal(mock.state.brokerRevoked, false, 'rotação não revoga sozinha');

    // Revogação com health do novo endpoint OK
    const env = { ...envSub, BROKER_NEW_HEALTH_URL: `${mock.base}/broker/new-health` };
    const revoke = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', receipt], env);
    assert.equal(revoke.status, 0, revoke.stderr);
    assert.equal(mock.state.brokerRevoked, true);
    assert.equal(verifyReceipts(receipt).ok, true);
  } finally { await mock.close(); }
});

test('broker: substituto com health falhando bloqueia revogação', async () => {
  const mock = await startMock({ brokerNewHealthOk: false });
  try {
    const r = await runCli(
      ['broker', '--rotate', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()],
      mock.env,
    );
    // AJUSTE documentado (gate novo F): substituto não verificado era
    // exit 0 enganoso; agora STOP com exit != 0. Asserções originais
    // (note STOP + não revogou) mantidas.
    assert.equal(r.status, 1, r.stderr);
    // VKB #4: rotate+revoke na mesma execução agora é proibido de saída
    assert.match(r.stderr, /rotate\+revoke na mesma execução é proibido/);
    assert.equal(mock.state.brokerRevoked, false);
  } finally { await mock.close(); }
});

test('broker sem endpoint configurado reporta ausência sem inventar', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env };
    delete env.BROKER_HEALTH_URL; delete env.BROKER_ROTATE_URL; delete env.BROKER_REVOKE_URL;
    const r = await runCli(['broker'], env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.health.configured, false);
    assert.match(out.note, /ausentes/);
  } finally { await mock.close(); }
});

test('recibo JSONL: hash encadeado íntegro entre execuções e adulteração detectada', async () => {
  const mock = await startMock();
  try {
    const receipt = tmpReceipt();
    for (const repo of [TARGET_REPO, 'https://github.com/vkb-lab/kaizen-prisma']) {
      const r = await runCli([
        'rebind', '--service', PILOT, '--repo', repo, '--branch', 'main',
        '--live', '--confirm', PILOT, '--poll-ms', '10', '--receipt', receipt,
      ], mock.env);
      assert.equal(r.status, 0, r.stderr + r.stdout);
    }
    const ok = await runCli(['receipt', '--file', receipt, '--verify'], mock.env);
    assert.equal(ok.status, 0, ok.stderr);
    const parsed = JSON.parse(ok.stdout);
    assert.equal(parsed.verification.ok, true);
    assert.equal(parsed.verification.count, 4, 'intent+resultado por rebind (VKB #3)');
    assert.equal(parsed.entries[1].prevHash, parsed.entries[0].hash);
    assert.equal(parsed.entries[0].result, 'intent');

    // Adultera a primeira linha: a verificação tem de falhar
    const { writeFileSync } = await import('node:fs');
    const lines = readFileSync(receipt, 'utf8').trim().split('\n');
    const first = JSON.parse(lines[0]);
    first.result = 'adulterado';
    writeFileSync(receipt, [JSON.stringify(first), ...lines.slice(1)].join('\n') + '\n');
    const bad = await runCli(['receipt', '--file', receipt, '--verify'], mock.env);
    assert.equal(bad.status, 1);
    assert.equal(JSON.parse(bad.stdout).verification.ok, false);
  } finally { await mock.close(); }
});
