// Delta 7672460257 (disposição VKB 7697106557): autorização concluída
// e testada no código, sem Render. Manifesto SHA, vínculo
// decisão/identidade/SHA/snapshot/executor/nonce, raiz pinada,
// journal externo e reserva independente de nonce.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { signAuthorization, countersignAuthorization, loadTrustRoot } from '../src/authorization.mjs';
import { buildManifest, verifyManifest, snapshotDigest, buildBinding, verifyBinding, reserveAuthorizationBinding, manifestFileSha256 } from '../src/authorization-binding.mjs';
import { verifyReceipts } from '../src/receipt.mjs';
import { runCli } from './mock.mjs';

const PKG = dirname(dirname(fileURLToPath(import.meta.url)));
const snapshot = { deployId: 'dep-1', commitId: 'abc123', repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'mission/x', autoDeployTrigger: 'off', previousCredentialId: 'cred-anterior' };
const identity = { appId: 999, installationId: 4242, accountLogin: 'kaizen-OS' };

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'agk-delta-'));
  const gov = generateKeyPairSync('ed25519');
  const cyber = generateKeyPairSync('ed25519');
  const govPub = gov.publicKey.export({ type: 'spki', format: 'pem' });
  const root = { governancePublicKey: govPub, cyberPublicKey: cyber.publicKey.export({ type: 'spki', format: 'pem' }), cyberOpinion: { checkpointId: 7671830465, sha256: 'opiniao-pinada' }, anchorCustodian: 'custodiante-independente' };
  const rootPath = join(dir, 'trust-root.json');
  const raw = JSON.stringify(root, null, 2);
  writeFileSync(rootPath, raw);
  const trustRoot = loadTrustRoot({ trustRootPath: rootPath, trustRootSha256: createHash('sha256').update(raw).digest('hex') });
  const manifestSha256 = manifestFileSha256(PKG);
  const artifact = countersignAuthorization(signAuthorization({
    decisionId: 'DEC-DELTA-1', action: 'credentials', serviceId: 'srv-dbudrehsrm7s73eimq2g',
    workspaceId: 'tea-d8cu13jtqb8s739adr50', identity, executor: 'agencia-k-transition',
    to: { repo: 'https://github.com/KRepair/u2-render-read-proof', branch: 'main', sha: 'def456' },
    deploy: false, revoke: false, approvers: ['governanca', 'cyber'],
    expiresAt: new Date(Date.now() + 3600e3).toISOString(),
    snapshotSha256: snapshotDigest(snapshot), manifestSha256,
  }, gov.privateKey.export({ type: 'pkcs8', format: 'pem' })),
  cyber.privateKey.export({ type: 'pkcs8', format: 'pem' }), { checkpointId: 7671830465 });
  return { dir, govPub, trustRoot, manifestSha256, artifact, receiptPath: join(dir, 'recibos.jsonl'), journalDir: join(dir, 'journal-independente') };
}
const reserve = (f, over = {}) => reserveAuthorizationBinding({
  artifact: f.artifact, governancePublicKey: f.govPub, trustRoot: f.trustRoot,
  snapshot, manifestSha256: f.manifestSha256, receiptPath: f.receiptPath,
  journalDir: f.journalDir, genesisDecisionId: 'GEN-DELTA-1',
  action: 'credentials', serviceId: 'srv-dbudrehsrm7s73eimq2g',
  workspaceId: 'tea-d8cu13jtqb8s739adr50', identity, sha: 'def456', executor: 'agencia-k-transition', ...over,
});

test('DELTA manifesto: pacote íntegro verifica; adulteração/extra/ausente reprova', () => {
  const text = readFileSync(join(PKG, 'MANIFESTO.sha256'), 'utf8');
  // O manifesto entregue é regenerado a cada entrega; aqui provamos o
  // mecanismo sobre cópia controlada e o formato do real.
  const dir = mkdtempSync(join(tmpdir(), 'agk-man-'));
  mkdirSync(join(dir, 'src'));
  writeFileSync(join(dir, 'src/a.mjs'), 'export const a=1;\n');
  writeFileSync(join(dir, 'README.md'), 'x\n');
  const m = buildManifest(dir);
  writeFileSync(join(dir, 'MANIFESTO.sha256'), m.text);
  assert.equal(verifyManifest(dir, m.text).ok, true);
  writeFileSync(join(dir, 'src/a.mjs'), 'export const a=2;\n');
  assert.match(verifyManifest(dir, m.text).errors.join(), /MANIFEST_MISMATCH/);
  writeFileSync(join(dir, 'src/a.mjs'), 'export const a=1;\n');
  writeFileSync(join(dir, 'extra.txt'), 'surpresa');
  assert.match(verifyManifest(dir, m.text).errors.join(), /MANIFEST_MISSING/);
  assert.match(text, /^[0-9a-f]{64}  /m);
});

test('DELTA vínculo: hash amarra decisão/identidade/SHA/snapshot/executor/nonce/raiz/manifesto', () => {
  const f = fixture();
  const b = buildBinding({ decisionId: 'DEC-DELTA-1', identity, sha: 'def456', snapshot, executor: 'agencia-k-transition', nonce: f.artifact.nonce, manifestSha256: f.manifestSha256, trustRootFingerprint: f.trustRoot.fingerprint, journalAnchor: { count: 0, lastHash: 'GENESIS', genesisDecisionId: 'GEN-DELTA-1' } });
  assert.equal(verifyBinding(b, { decisionId: 'DEC-DELTA-1', identity, sha: 'def456', snapshot, executor: 'agencia-k-transition', nonce: f.artifact.nonce, manifestSha256: f.manifestSha256, trustRootFingerprint: f.trustRoot.fingerprint }).ok, true);
  for (const over of [{ sha: 'outro' }, { executor: 'outro' }, { nonce: 'outro' }, { manifestSha256: '0'.repeat(64) }, { snapshot: { ...snapshot, commitId: 'zzz' } }, { identity: { ...identity, accountLogin: 'vkb-lab' } }]) {
    assert.equal(verifyBinding(b, over).ok, false, JSON.stringify(over));
  }
  assert.equal(verifyBinding({ ...b, sha: 'adulterado' }).ok, false);
  assert.throws(() => snapshotDigest({ deployId: 'x' }), /SNAPSHOT_INCOMPLETE/);
});

test('DELTA reserva independente: autorização Governança+Cyber reserva nonce no journal externo, sem Render; replay recusado', () => {
  const f = fixture();
  const r = reserve(f);
  assert.equal(r.ok, true);
  assert.equal(r.liveAuthorized, false);
  assert.equal(r.binding.decisionId, 'DEC-DELTA-1');
  assert.equal(r.binding.trustRootFingerprint, f.trustRoot.fingerprint);
  assert.equal(r.journalAnchor.count, 1);
  assert.equal(r.journalAnchor.genesisDecisionId, 'GEN-DELTA-1');
  assert.equal(verifyReceipts(f.receiptPath, { externalAnchorDir: f.journalDir, requireExternalAnchor: true }).ok, true);
  assert.throws(() => reserve(f), /NONCE_REPLAY/);
});

test('DELTA fail-closed: snapshot/manifesto divergente, sem raiz, sem journal ou sem Cyber = STOP sem reserva', () => {
  const f = fixture();
  assert.throws(() => reserve(f, { snapshot: { ...snapshot, commitId: 'trocado' } }), /AUTHORIZATION_SNAPSHOT/);
  assert.throws(() => reserve(f, { manifestSha256: 'f'.repeat(64) }), /AUTHORIZATION_MANIFEST/);
  assert.throws(() => reserve(f, { trustRoot: null }), /raiz de confiança/);
  assert.throws(() => reserve(f, { journalDir: '' }), /journal externo/);
  const semCyber = { ...f.artifact }; delete semCyber.cyberCountersignature;
  assert.throws(() => reserve(f, { artifact: semCyber }), /AUTHORIZATION_CYBER_UNPROVEN/);
  assert.equal(verifyReceipts(f.receiptPath).count, 0, 'nenhuma reserva gravada nas recusas');
});

test('DELTA CLI manifest verify + binding-reserve offline', async () => {
  const f = fixture();
  const artPath = join(f.dir, 'autorizacao.json'); writeFileSync(artPath, JSON.stringify(f.artifact));
  const snapPath = join(f.dir, 'snapshot.json'); writeFileSync(snapPath, JSON.stringify(snapshot));
  const rootPath = join(f.dir, 'trust-root.json');
  const env = { ...process.env, GOVERNANCE_PUBLIC_KEY: f.govPub, TRUST_ROOT_PATH: rootPath, TRUST_ROOT_SHA256: f.trustRoot.fingerprint, EVIDENCE_ANCHOR_DIR: f.journalDir, EVIDENCE_GENESIS_DECISION_ID: 'GEN-DELTA-1' };
  const r = await runCli(['authorize', 'binding-reserve', '--artifact', artPath, '--snapshot', snapPath, '--receipt', f.receiptPath], env);
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true); assert.equal(out.liveAuthorized, false);
  assert.equal(out.binding.manifestSha256, f.manifestSha256);
});
