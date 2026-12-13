// Regressões da convergência VKB 7671705692 + Cyber 7671830465 sobre
// b802fbb4. Cada teste falharia na base revisada.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startMock, runCli, PILOT_ID, BROKER_ID } from './mock.mjs';
import { qualifyPilot, PILOT } from '../src/git-credentials.mjs';
import { validateNativeIdentity } from '../src/identity.mjs';
import { verifyAuthorization, verifyAttestation, loadTrustRoot } from '../src/authorization.mjs';
import { appendReceipt, reserveIntent, verifyReceipts, externalAnchorPath } from '../src/receipt.mjs';
import { verifySubstitute } from '../src/broker.mjs';
import { envConfig } from '../src/config.mjs';
import { HttpClient } from '../src/http.mjs';

const PILOT_NAME = 'kaizen-krepair-r2-hml-preview';
const TARGET_REPO = 'https://github.com/kaizen-OS/kaizen-prisma';
const tmpReceipt = () => join(mkdtempSync(join(tmpdir(), 'agk-conv-')), 'recibos.jsonl');
const liveArgs = (receipt, extra = []) => [
  'rebind', '--service', PILOT_NAME, '--repo', TARGET_REPO, '--branch', 'main',
  '--live', '--confirm', PILOT_NAME, '--poll-ms', '10', '--receipt', receipt, ...extra,
];

const exactService = {
  id: PILOT.serviceId, name: PILOT.serviceName, type: 'static_site',
  ownerId: PILOT.workspaceId, repo: PILOT.repoUrl, branch: PILOT.branch,
  autoDeployTrigger: 'off', suspended: 'not_suspended',
};
const exactBinding = {
  decisionId: 'DEC-PILOT', workspaceId: PILOT.workspaceId, serviceId: PILOT.serviceId,
  repoId: 12345, repoFullName: PILOT.repoFullName, branch: PILOT.branch,
  credentialId: 'cred-independente-1', installationId: 888000,
  providerAccountId: 777, providerAccountLogin: 'identidade-independente',
  providerAccountType: 'User', repositorySelection: 'selected', repoIncluded: true,
  repoAccess: 'read', previousCredentialId: 'cred-vkb-1', recoveryControl: true,
};
const exactSnapshot = {
  deployId: 'dep-pilot', commitId: 'abc123', repo: PILOT.repoUrl, branch: PILOT.branch,
  autoDeployTrigger: 'off', previousCredentialId: 'cred-vkb-1',
};
const exactAuthorization = {
  decisionId: 'DEC-PILOT', action: 'credentials', serviceId: PILOT.serviceId,
  executor: 'agencia-k-transition', deploy: false, revoke: false,
};

// #1 Qualificação real do piloto + independência dos 16 e do broker
test('CONV1 qualify-pilot: critérios exatos qualificam sem migrar 16 nem rotacionar broker', () => {
  const q = qualifyPilot({
    service: exactService, binding: exactBinding, authorization: exactAuthorization,
    externalAnchor: { count: 0, genesisDecisionId: 'GEN-1' }, snapshot: exactSnapshot,
  });
  assert.equal(q.qualified, true, JSON.stringify(q.criteria.filter((c) => !c.ok)));
  assert.equal(q.independence.other15Touched, false);
  assert.equal(q.independence.brokerRotationRequired, false);
  assert.equal(q.independence.deployRequired, false);
  assert.equal(q.independence.patchRepoBranchRequired, false);
  assert.ok(q.executionCriteria.some((c) => /nenhum PATCH/.test(c)));
  // Sem binding real: não qualifica, e o que falta é identidade/snapshot,
  // nunca os outros 15 ou o broker.
  const bare = qualifyPilot({ service: exactService });
  assert.equal(bare.qualified, false);
  assert.equal(bare.criteria.find((c) => c.id === 'independence-16-broker').ok, true);
  assert.match(bare.verdict, /nenhuma migração dos 16 nem rotação do broker/);
  // Mesmo nome de org, credentialId igual ao anterior = nenhuma troca.
  assert.equal(validateNativeIdentity({ ...exactBinding, credentialId: 'cred-vkb-1' }).ok, false);
  // Identidade atual vkb-lab não é independente; User independente é elegível.
  assert.equal(validateNativeIdentity({ ...exactBinding, providerAccountLogin: 'vkb-lab' }).ok, false);
  assert.equal(validateNativeIdentity(exactBinding).ok, true);
});

test('CONV1 qualify-pilot CLI somente-leitura: readback exato sem binding/autorização = não qualificado', async () => {
  const mock = await startMock({ pilotExact: true });
  try {
    const env = { ...mock.env }; delete env.AUTHORIZATION_DIR; delete env.ATTESTATION_DIR;
    const r = await runCli(['credentials', 'qualify-pilot', '--receipt', tmpReceipt()], env);
    assert.equal(r.status, 1);
    const out = JSON.parse(r.stdout);
    assert.equal(out.qualified, false);
    assert.equal(out.readback.type, 'static_site');
    assert.equal(out.criteria.find((c) => c.id === 'static-site').ok, true);
    assert.equal(out.criteria.find((c) => c.id === 'native-identity').ok, false);
    assert.equal(mock.writes().length, 0, 'qualify-pilot não escreve');
    assert.equal(mock.state.requests.some((q) => q.path.endsWith('/env-vars')), false);
  } finally { await mock.close(); }
});

// #2 Raiz de confiança + contra-assinatura Cyber + atestado estrito
test('CONV2 approvers strings sem contra-assinatura Cyber não autorizam live', async () => {
  const mock = await startMock();
  try {
    const trustRoot = loadTrustRoot(envConfig(mock.env));
    const pub = readFileSync(mock.env.GOVERNANCE_PUBLIC_KEY_PATH, 'utf8');
    const artifact = mock.signAuthorization({
      decisionId: 'DEC-STRINGS', action: 'rebind', serviceId: PILOT_ID,
      workspaceId: 'tea-mock', executor: 'agencia-k-transition',
      identity: { appId: 999, installationId: 4242, accountLogin: 'kaizen-OS' },
      from: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main' },
      to: { repo: TARGET_REPO, branch: 'main', gitCredentials: 'kaizen-OS', sha: 'def456newcommit' },
      deploy: false, revoke: false,
    });
    const scope = {
      action: 'rebind', serviceId: PILOT_ID, workspaceId: 'tea-mock',
      identity: { appId: 999, installationId: 4242, accountLogin: 'kaizen-OS' },
      sha: 'def456newcommit', trustRoot, executor: 'agencia-k-transition',
    };
    const v = verifyAuthorization(artifact, pub, scope);
    assert.equal(v.ok, false);
    assert.match(v.errors.join(), /AUTHORIZATION_CYBER_UNPROVEN/);
    // Fingerprint da raiz divergente = STOP
    assert.throws(
      () => loadTrustRoot({ ...envConfig(mock.env), trustRootSha256: '0'.repeat(64) }),
      /TRUST_ROOT_FINGERPRINT_MISMATCH/,
    );
    // Live sem raiz de confiança = STOP sem PATCH
    const env = { ...mock.env }; delete env.TRUST_ROOT_PATH; delete env.TRUST_ROOT_SHA256;
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /TRUST_ROOT_MISSING/);
    assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 0);
  } finally { await mock.close(); }
});

test('CONV2 atestado sem vínculo completo/validade é recusado (estrito)', async () => {
  const mock = await startMock();
  try {
    const pub = readFileSync(mock.env.GOVERNANCE_PUBLIC_KEY_PATH, 'utf8');
    const weak = mock.signAttestation({ serviceId: PILOT_ID, toCredential: 'kaizen-OS' });
    delete weak.expiresAt;
    const { signAttestation } = await import('../src/authorization.mjs');
    const resigned = signAttestation(
      { actor: 'operador', at: new Date().toISOString(), serviceId: PILOT_ID, toCredential: 'kaizen-OS' },
      mock.governancePrivateKeyPem,
    );
    const v = verifyAttestation(resigned, pub, {
      serviceId: PILOT_ID, toCredential: 'kaizen-OS',
      strict: { workspaceId: 'tea-mock', serviceId: PILOT_ID, repoFullName: 'kaizen-OS/kaizen-prisma', branch: 'main' },
    });
    assert.equal(v.ok, false);
    assert.match(v.errors.join(), /ATTESTATION_STRICT/);
    assert.match(v.errors.join(), /expiresAt obrigatório/);
  } finally { await mock.close(); }
});

// #3 Snapshot obrigatório + rollback integral + recuperação autorizada
test('CONV3 sem deploy ID/SHA anterior live é STOP antes de qualquer escrita', async () => {
  const mock = await startMock({ noLiveDeploy: true });
  try {
    const r = await runCli(liveArgs(tmpReceipt(), ['--deploy']), mock.env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /snapshot anterior incompleto/);
    assert.equal(mock.writes().filter((w) => w.path.startsWith('/render')).length, 0);
  } finally { await mock.close(); }
});

test('CONV3 rollback com credencial não verificada é integral false', async () => {
  const mock = await startMock({ brokerNewHealthOk: false });
  try {
    // Só o atestado de ida; sem atestado de retorno da credencial.
    const attDir = mkdtempSync(join(tmpdir(), 'agk-att-'));
    copyFileSync(join(mock.attDir, 'pilot-to-kaizen.json'), join(attDir, 'pilot-to-kaizen.json'));
    const env = { ...mock.env, ATTESTATION_DIR: attDir };
    const r = await runCli(
      liveArgs(tmpReceipt(), ['--deploy', '--health', '--health-url', `${mock.base}/broker/new-health`]),
      env,
    );
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.rollback.credentialRollback.verified, false);
    assert.equal(out.rollback.verified, false, 'integral false se credencial não verificada');
    assert.equal(out.result, 'rollback-unverified');
  } finally { await mock.close(); }
});

// #4 Broker: mock não autoriza, workspace exato, intent antes do POST
test('CONV4 health MOCK não autoriza revogação; workspace divergente não verifica', async () => {
  const mock = await startMock();
  try {
    const env = { ...mock.env, BROKER_NEW_HEALTH_URL: `${mock.base}/broker/new-health` };
    const r = await runCli(['broker', '--revoke', '--live', '--confirm', 'broker', '--receipt', tmpReceipt()], env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /EARLY_REVOCATION/);
    assert.equal(mock.state.brokerRevoked, false);
    const cfg = envConfig({ ...mock.env, BROKER_SUBSTITUTE_RENDER_API_KEY: 'nova-chave' });
    const wrong = await verifySubstitute({
      cfg, http: new HttpClient({ env: mock.env }),
      expected: { workspaceId: 'tea-outro', consumer: 'kaizen-ci-broker', version: 'render-api-key-substitute', custodian: 'custodiante-mock' },
    });
    assert.equal(wrong.ok, false, 'owners.length>0 não basta: workspace exato');
  } finally { await mock.close(); }
});

test('CONV4 intent do broker reservado antes do POST; erro incerto sem nova mutação', async () => {
  const mock = await startMock({ rotateError500: true });
  try {
    const receipt = tmpReceipt();
    const env = { ...mock.env, BROKER_SUBSTITUTE_RENDER_API_KEY: 'nova-chave' };
    const r = await runCli(['broker', '--rotate', '--live', '--confirm', 'broker', '--receipt', receipt], env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /UNCERTAIN/);
    const lines = readFileSync(receipt, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines[0].result, 'intent', 'intent+nonce reservados antes do POST');
    assert.ok(lines[0].reservedNonce);
    assert.equal(lines.at(-1).result, 'uncertain');
    assert.equal(mock.state.requests.filter((q) => q.path === '/broker/rotate').length, 1, 'sem retry mutante');
  } finally { await mock.close(); }
});

// #5 Âncora externa fail-closed, genesis, perda simultânea, concorrência
test('CONV5 âncora externa ausente/genesis não autorizado/perda simultânea recusados', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'agk-anchor-'));
  const receipt = join(dir, 'recibos.jsonl');
  const anchorDir = join(dir, 'journal');
  assert.throws(
    () => reserveIntent(receipt, { command: 'x' }, {}, { externalAnchorDir: anchorDir, reserveNonce: 'n1' }),
    /RECEIPT_GENESIS_UNAUTHORIZED/,
  );
  reserveIntent(receipt, { command: 'x' }, {}, { externalAnchorDir: anchorDir, genesisDecisionId: 'GEN-1', reserveNonce: 'n1' });
  assert.equal(verifyReceipts(receipt, { externalAnchorDir: anchorDir, requireExternalAnchor: true }).ok, true);
  assert.throws(
    () => reserveIntent(receipt, { command: 'x' }, {}, { externalAnchorDir: anchorDir, genesisDecisionId: 'GEN-1', reserveNonce: 'n1' }),
    /NONCE_REPLAY/,
  );
  // Perda simultânea JSONL + âncora local + âncora externa: sem genesis
  // autorizado novo, recusado (não vira continuidade).
  rmSync(receipt); rmSync(`${receipt}.anchor.json`);
  rmSync(externalAnchorPath(receipt, anchorDir));
  assert.throws(
    () => appendReceipt(receipt, { command: 'x', result: 'ok' }, {}, { externalAnchorDir: anchorDir, requireExternalAnchor: true }),
    /RECEIPT_GENESIS_UNAUTHORIZED/,
  );
  // Live sem EVIDENCE_ANCHOR_DIR é STOP
  const mock = await startMock();
  try {
    const env = { ...mock.env }; delete env.EVIDENCE_ANCHOR_DIR;
    const r = await runCli(liveArgs(tmpReceipt()), env);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /RECEIPT_EXTERNAL_ANCHOR_MISSING/);
    assert.equal(mock.writes().filter((w) => w.method === 'PATCH').length, 0);
  } finally { await mock.close(); }
});

test('CONV5 concorrência: dois processos reservando o mesmo nonce, só um vence', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'agk-conc-'));
  const receipt = join(dir, 'recibos.jsonl');
  const anchorDir = join(dir, 'journal');
  const script = join(dir, 'reserve.mjs');
  const receiptModule = new URL('../src/receipt.mjs', import.meta.url).pathname;
  writeFileSync(script, `
import { reserveIntent } from ${JSON.stringify(receiptModule)};
try {
  reserveIntent(${JSON.stringify(receipt)}, { command: 'x' }, {}, {
    externalAnchorDir: ${JSON.stringify(anchorDir)},
    genesisDecisionId: 'GEN-1', reserveNonce: 'nonce-concorrente',
  });
  console.log('OK');
} catch (e) { console.log('STOP:' + e.message); }
`);
  const run = () => new Promise((resolve) => {
    const child = spawn(process.execPath, [script]);
    let out = '';
    child.stdout.on('data', (c) => { out += c; });
    child.on('close', () => resolve(out.trim()));
  });
  const results = await Promise.all([run(), run()]);
  assert.equal(results.filter((r) => r === 'OK').length, 1, JSON.stringify(results));
  assert.equal(results.filter((r) => r.startsWith('STOP:')).length, 1, JSON.stringify(results));
  assert.equal(verifyReceipts(receipt, { externalAnchorDir: anchorDir, requireExternalAnchor: true }).ok, true);
  assert.ok(existsSync(externalAnchorPath(receipt, anchorDir)));
  assert.equal(readdirSync(anchorDir).length, 1);
});
