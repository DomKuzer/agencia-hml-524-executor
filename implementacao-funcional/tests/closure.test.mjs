import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { startMock, runCli, PILOT_ID, BROKER_ID } from './mock.mjs';
import { loadAlvos16, validateAlvos16, diffTargetsVsInventory } from '../src/alvos.mjs';
import { verifyAuthorization, signAuthorization } from '../src/authorization.mjs';
import { pollDeploy } from '../src/rebind.mjs';
import { brokerHealth, verifySubstitute } from '../src/broker.mjs';
import { envConfig } from '../src/config.mjs';
import { HttpClient } from '../src/http.mjs';

const TARGET_REPO = 'https://github.com/kaizen-OS/kaizen-prisma';
const PILOT = 'kaizen-krepair-r2-hml-preview';
const tmpReceipt = () => join(mkdtempSync(join(tmpdir(), 'agk-')), 'recibos.jsonl');
const liveArgs = (receipt, extra = []) => [
  'rebind', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main',
  '--live', '--confirm', PILOT, '--poll-ms', '10', '--receipt', receipt, ...extra,
];

// A. Allowlist dos 16
test('A alvos-16: schema válido, 16 ids únicos, piloto U2, branch null onde ausente', () => {
  const alvos = loadAlvos16();
  assert.equal(alvos.services.length, 16);
  assert.equal(new Set(alvos.services.map((s) => s.id)).size, 16);
  assert.equal(alvos.services.find((s) => s.pilotU2).id, PILOT_ID);
  assert.equal(alvos.services.find((s) => s.name === 'kaizen-k-compute-v1-hml').originBranch, null);
  assert.ok(alvos.services.every((s) => s.gitCredentialsAtual === 'vkb-lab'));
  assert.equal(alvos.services.filter((s) => s.papel).length, 3, 'papel só onde publicado');
  const broken = structuredClone(alvos); broken.services.pop();
  assert.equal(validateAlvos16(broken).ok, false);
  const dup = structuredClone(alvos); dup.services[1].id = dup.services[0].id;
  assert.equal(validateAlvos16(dup).ok, false);
});

test('A discover faz diff alvos-16 × inventário', async () => {
  const mock = await startMock();
  try {
    const r = await runCli(['discover', '--json'], mock.env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.diffSource, 'alvos-16.json');
    assert.equal(out.diff.matched.length, 2);
    assert.equal(out.diff.missing.length, 14);
    const diff = diffTargetsVsInventory(loadAlvos16().services, []);
    assert.equal(diff.missing.length, 16);
  } finally { await mock.close(); }
});

test('A live fora da allowlist / id divergente é recusado sem escrita Render', async () => {
  const mock = await startMock({ serviceId: 'srv-fora000000000000000', serviceName: 'servico-fora' });
  try {
    const r = await runCli([
      'rebind', '--service', 'servico-fora', '--repo', TARGET_REPO, '--branch', 'main',
      '--live', '--confirm', 'servico-fora', '--receipt', tmpReceipt(),
    ], mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /ALLOWLIST_STOP/);
    assert.equal(mock.writes().filter((w) => w.path.startsWith('/render')).length, 0);
  } finally { await mock.close(); }
});

// D. Autorização Governança
test('D autorização: sem artefato live é recusado', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env }; delete env.AUTHORIZATION_DIR;
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /AUTHORIZATION_STOP/);
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma');
  } finally { await mock.close(); }
});

test('D autorização: expirada, escopo errado, assinatura inválida e nonce replay recusados', async () => {
  const mock = await startMock();
  try {
    const pub = readFileSync(mock.env.GOVERNANCE_PUBLIC_KEY_PATH, 'utf8');
    const base = {
      decisionId: 'DEC-X', action: 'rebind', serviceId: PILOT_ID,
      from: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main' },
      to: { repo: TARGET_REPO, branch: 'main', gitCredentials: 'kaizen-OS' },
      deploy: true, revoke: false,
    };
    const scope = { action: 'rebind', serviceId: PILOT_ID, from: base.from, to: base.to, deploy: true };
    const expired = mock.signAuthorization({ ...base, expiresAt: new Date(Date.now() - 1000).toISOString() });
    assert.match(verifyAuthorization(expired, pub, scope).errors.join(), /EXPIRED/);
    const wrongScope = mock.signAuthorization({ ...base, to: { ...base.to, branch: 'outra' } });
    assert.match(verifyAuthorization(wrongScope, pub, scope).errors.join(), /SCOPE/);
    const good = mock.signAuthorization(base);
    assert.equal(verifyAuthorization(good, pub, scope).ok, true);
    const tampered = { ...good, deploy: false, to: { ...base.to, repo: 'https://github.com/kaizen-OS/outro' } };
    assert.match(verifyAuthorization(tampered, pub, scope).errors.join(), /BAD_SIGNATURE/);
    const other = generateKeyPairSync('ed25519');
    const foreign = signAuthorization({ ...base, approvers: ['governanca', 'cyber'], expiresAt: new Date(Date.now() + 3600e3).toISOString() }, other.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    assert.match(verifyAuthorization(foreign, pub, scope).errors.join(), /BAD_SIGNATURE/);
    assert.match(verifyAuthorization(good, pub, { ...scope, receipts: [{ authorization: { nonce: good.nonce } }] }).errors.join(), /NONCE_REPLAY/);
    const noCyber = mock.signAuthorization({ ...base, approvers: ['governanca'] });
    assert.match(verifyAuthorization(noCyber, pub, scope).errors.join(), /Cyber/);
  } finally { await mock.close(); }
});

test('D authorize sign/verify via CLI (chave privada só de env)', async () => {
  const mock = await startMock();
  try {
    const dir = mkdtempSync(join(tmpdir(), 'agk-auth-'));
    const payloadPath = join(dir, 'payload.json');
    writeFileSync(payloadPath, JSON.stringify({
      decisionId: 'DEC-CLI', action: 'rebind', serviceId: PILOT_ID,
      from: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main' },
      to: { repo: TARGET_REPO, branch: 'main', gitCredentials: 'kaizen-OS' },
      deploy: false, revoke: false, approvers: ['governanca', 'cyber'],
      expiresAt: new Date(Date.now() + 3600e3).toISOString(),
    }));
    const env = { ...mock.env, GOVERNANCE_PRIVATE_KEY: mock.governancePrivateKeyPem };
    const signed = await runCli(['authorize', 'sign', '--payload', payloadPath], env);
    assert.equal(signed.status, 0, signed.stderr);
    const artifact = JSON.parse(signed.stdout);
    assert.ok(artifact.signature && artifact.nonce);
    const artifactPath = join(dir, 'artifact.json');
    writeFileSync(artifactPath, JSON.stringify(artifact));
    const verified = await runCli(['authorize', 'verify', '--artifact', artifactPath], mock.env);
    assert.equal(verified.status, 0, verified.stderr);
    assert.equal(JSON.parse(verified.stdout).ok, true);
  } finally { await mock.close(); }
});

// C. Identidade provada
test('C PAT pessoal com env mentindo tipo App é recusado', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env, GITHUB_TOKEN: 'ghp_fakepersonaltoken123', GITHUB_IDENTITY_TYPE: 'github-app-installation' };
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /PERSONAL_TOKEN_AS_AUTOMATION/);
    assert.equal(mock.writes().filter((w) => w.path.startsWith('/render')).length, 0);
  } finally { await mock.close(); }
});

test('C sem GitHub App não há prova de identidade para live', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env }; delete env.GITHUB_APP_ID; delete env.GITHUB_APP_PRIVATE_KEY_PATH;
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /IDENTITY_NOT_PROVEN/);
  } finally { await mock.close(); }
});

test('C instalação em conta User / com escrita / Luciana é recusada', async () => {
  for (const options of [
    { installationAccountType: 'User' },
    { installationPermissions: { contents: 'write', metadata: 'read' } },
    { installationAccountLogin: 'luciana-kuzer' },
  ]) {
    const mock = await startMock(options);
    try {
      const r = await runCli(liveArgs(tmpReceipt()), mock.env);
      assert.equal(r.status, 1, JSON.stringify(options));
      assert.match(r.stderr, /IDENTITY_|PERSONAL_IDENTITY/);
      assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 0);
    } finally { await mock.close(); }
  }
});

test('C mint é escopado (repository_ids + permissions read) e prova vai ao recibo', async () => {
  const mock = await startMock();
  try {
    const receipt = tmpReceipt();
    const env = { ...mock.env, GITHUB_REPOSITORY_IDS: '12345' };
    const r = await runCli(liveArgs(receipt, ['--deploy']), env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const mint = mock.state.requests.find((q) => q.path.endsWith('/access_tokens'));
    assert.deepEqual(mint.body.repository_ids, [12345]);
    assert.deepEqual(mint.body.permissions, { contents: 'read', metadata: 'read' });
    const out = JSON.parse(r.stdout);
    assert.equal(out.identityProof.appSlug, 'agencia-k-transition');
    assert.equal(out.identityProof.accountType, 'Organization');
    assert.equal(out.authorization.decisionId, 'MOCK-DEC-1');
    assert.equal(out.credentialProof.deployExactCommit.match, true);
    assert.ok(readFileSync(receipt, 'utf8').includes('agencia-k-transition'));
  } finally { await mock.close(); }
});

test('C owner Render divergente do esperado é STOP', async () => {
  const mock = await startMock();
  try {
    const r = await runCli(liveArgs(tmpReceipt(), ['--expected-owner-id', 'tea-outro']), mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /RENDER_OWNER_MISMATCH/);
  } finally { await mock.close(); }
});

// B/E. Git Credentials
test('B credentials plan: baseline kaizen-OS sem Render app = bloqueado, sem inventar', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env }; delete env.RENDER_GITHUB_APP_JWT; delete env.ATTESTATION_DIR;
    const r = await runCli(['credentials', 'plan', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main'], env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.verified, false);
    assert.ok(out.plan.blocked.includes(2));
    assert.match(out.plan.limit, /Sem endpoint API/);
    const v = await runCli(['credentials', 'verify', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main'], env);
    assert.equal(v.status, 1, 'verify não verificado sai != 0');
  } finally { await mock.close(); }
});

test('B credentials verify+live registra atestado no recibo sem escrita Render', async () => {
  const mock = await startMock();
  try {
    const receipt = tmpReceipt();
    const r = await runCli(['credentials', 'verify', '--service', PILOT, '--repo', TARGET_REPO, '--branch', 'main',
      '--live', '--confirm', PILOT, '--receipt', receipt], mock.env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const out = JSON.parse(r.stdout);
    assert.equal(out.verified, true);
    assert.equal(out.credentialProof.attestation.actor, 'operador-dashboard-mock');
    assert.equal(mock.writes().filter((w) => w.path.startsWith('/render')).length, 0);
    assert.ok(readFileSync(receipt, 'utf8').includes('assisted-step-recorded'));
  } finally { await mock.close(); }
});

test('B rebind sem atestado de credencial é STOP antes do PATCH', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env }; delete env.ATTESTATION_DIR;
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /CREDENTIALS_STOP/);
    assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 0);
  } finally { await mock.close(); }
});

test('B campo de credencial exposto divergente é STOP (PATCH não troca credencial)', async () => {
  const mock = await startMock({ exposeCredential: 'vkb-lab' });
  try {
    const r = await runCli(liveArgs(tmpReceipt()), mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /CREDENTIALS_STOP/);
    assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 0);
  } finally { await mock.close(); }
});

test('B mock fiel: PATCH sem credencial com acesso => deploy falha => STOP+rollback', async () => {
  const mock = await startMock({ credentialAccess: ['vkb-lab/kaizen-prisma'] });
  try {
    const r = await runCli(liveArgs(tmpReceipt(), ['--deploy']), mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /STOP/);
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma', 'rollback restaurou origem');
    const out = JSON.parse(r.stdout);
    assert.equal(out.result, 'rolled-back');
    assert.equal(out.rollback.credentialRollback.verified, true, 'atestado de retorno presente no mock');
  } finally { await mock.close(); }
});

// E. Poll exato / SHA / reconciliação / retry
test('E poll só pelo deployId exato (outro deploy live não prova o nosso)', async () => {
  const steps = [];
  const fakeRender = { listDeploys: async () => [{ id: 'dep-outro', status: 'live', commitId: 'x' }] };
  await assert.rejects(
    pollDeploy(fakeRender, 'srv-x', 'dep-nosso', { timeoutMs: 60, pollMs: 10, steps }),
    /UNCERTAIN: timeout aguardando deploy dep-nosso/,
  );
});

test('E commit do deploy divergente do SHA da branch alvo => rollback', async () => {
  const mock = await startMock({ deployCommit: 'commit-errado' });
  try {
    const r = await runCli(liveArgs(tmpReceipt(), ['--deploy']), mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /commit commit-errado ≠ SHA/);
    assert.equal(mock.state.service.repo, 'https://github.com/vkb-lab/kaizen-prisma');
  } finally { await mock.close(); }
});

test('E PATCH com erro após aplicar é reconciliado via GET', async () => {
  const mock = await startMock({ patchErrorAfterApply: true });
  try {
    const r = await runCli(liveArgs(tmpReceipt()), mock.env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.ok(JSON.parse(r.stdout).steps.some((s) => s.step === 'patch' && s.reconciled));
  } finally { await mock.close(); }
});

test('E readback com atraso eventual passa no retry curto', async () => {
  const mock = await startMock({ readbackLag: true });
  try {
    const r = await runCli(liveArgs(tmpReceipt()), mock.env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.ok(JSON.parse(r.stdout).steps.some((s) => s.step === 'readback' && s.attempt === 2));
  } finally { await mock.close(); }
});

// F. Broker real × mock
test('F broker --real: somente leitura, env-vars NÃO chamado, sem valor', async () => {
  const mock = await startMock();
  try {
    const r = await runCli(['broker', '--real'], mock.env);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.realStatus.serviceId, BROKER_ID);
    assert.equal(out.realStatus.endpointPublished, false);
    // Convergência Cyber #4: env-vars pode retornar valores; não chamar.
    assert.equal(out.realStatus.render.renderApiKeyPresent, null);
    assert.equal(mock.state.requests.some((q) => q.path.endsWith('/env-vars')), false);
    assert.ok(!r.stdout.includes('broker-env-value-must-not-leak'), 'valor de env nunca vaza');
    assert.equal(mock.writes().length, 0);
  } finally { await mock.close(); }
});

test('F health 2xx vazio não verifica; health antigo não é substituto', async () => {
  const mock = await startMock({ brokerHealthEmpty: true, rotateNoNewHealth: true });
  try {
    const cfg = envConfig(mock.env);
    const health = await brokerHealth(cfg, new HttpClient({ env: mock.env }));
    assert.equal(health.ok, false);
    const r = await runCli(['broker', '--rotate', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], mock.env);
    assert.equal(r.status, 1, 'substituto sem health novo = STOP exit != 0 (sem fallback p/ antigo)');
    assert.match(r.stderr, /substituto NÃO verificado/);
    assert.equal(mock.state.brokerRevoked, false);
  } finally { await mock.close(); }
});

test('F substituto funcional: nova chave lê workspace Render antes de revogar', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env, BROKER_SUBSTITUTE_RENDER_API_KEY: 'nova-chave-substituta' };
    const cfg = envConfig(env);
    const sub = await verifySubstitute({ cfg, http: new HttpClient({ env }), expected: { workspaceId: 'tea-mock', consumer: 'kaizen-ci-broker', version: 'render-api-key-substitute', custodian: 'custodiante-mock' } });
    assert.equal(sub.ok, true);
    assert.equal(sub.method, 'functional');
    const receipt = tmpReceipt();
    const r = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', receipt], env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.equal(JSON.parse(r.stdout).substitute.method, 'functional');
    assert.equal(mock.state.brokerRevoked, true);
    assert.ok(!readFileSync(receipt, 'utf8').includes('nova-chave-substituta'));
  } finally { await mock.close(); }
});

test('F broker live sem autorização assinada é recusado', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env, BROKER_NEW_HEALTH_URL: `${mock.base}/broker/new-health` };
    delete env.AUTHORIZATION_DIR;
    const r = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /AUTHORIZATION_STOP/);
    assert.equal(mock.state.brokerRevoked, false);
  } finally { await mock.close(); }
});

test('F revogação assistida com atestado assinado, sem endpoint inventado', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env, BROKER_SUBSTITUTE_RENDER_API_KEY: 'nova-chave-substituta' };
    delete env.BROKER_REVOKE_URL; delete env.BROKER_ROTATE_URL;
    const r = await runCli(['broker', '--revoke', '--assisted', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], env);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const out = JSON.parse(r.stdout);
    assert.equal(out.revocation.assisted, true);
    assert.equal(out.revocation.attestation.actor, 'custodiante-mock');
    assert.equal(mock.state.brokerRevoked, false, 'nenhum endpoint mock chamado no caminho assistido');
  } finally { await mock.close(); }
});
