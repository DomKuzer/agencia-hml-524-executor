import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { signAuthorization, signAttestation, countersignAuthorization } from '../src/authorization.mjs';
import { createHash } from 'node:crypto';

export const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.mjs');
export const PILOT_ID = 'srv-dbudrehsrm7s73eimq2g';
export const BROKER_ID = 'srv-dc40tfgu01pc73ei3sl0';
const in2h = () => new Date(Date.now() + 2 * 3600 * 1000).toISOString();

// MOCK fiel (rotulado): GitHub App+instalação, Render, broker MOCK.
// Simula o estado APÓS as precondições humanas: App institucional
// instalado, Render GitHub App na org alvo, atestados Dashboard assinados
// e autorizações Governança+Cyber assinadas (fixtures Ed25519/RSA
// geradas por execução, só em tmp). PATCH repo NÃO troca credencial:
// deploy de repo fora de credentialAccess falha 422, como no Render real
// sem credencial com acesso. options: readbackDivergence, deployStatus,
// brokerNewHealthOk, credentialAccess, exposeCredential, deployCommit,
// patchErrorAfterApply, readbackLag, brokerHealthEmpty,
// rotateNoNewHealth, installationAccountType, installationPermissions,
// renderAppMissingKaizenOS, serviceId, serviceName.
export async function startMock(options = {}) {
  const state = {
    service: {
      id: options.serviceId || PILOT_ID,
      name: options.serviceName || 'kaizen-krepair-r2-hml-preview',
      type: options.pilotExact ? 'static_site' : 'web_service',
      ownerId: options.pilotExact ? 'tea-d8cu13jtqb8s739adr50' : 'tea-mock',
      repo: 'https://github.com/vkb-lab/kaizen-prisma',
      branch: options.pilotExact ? 'mission/krepair-r2-media-scale-v1-hml-20261116' : 'main',
      autoDeployTrigger: options.pilotExact ? 'off' : 'commit',
      serviceDetails: { url: null },
      ...(options.exposeCredential ? { gitCredentials: { login: options.exposeCredential } } : {}),
    },
    brokerService: {
      id: BROKER_ID, name: 'kaizen-ci-broker', type: 'background_worker',
      ownerId: 'tea-mock', repo: 'https://github.com/vkb-lab/kaizen-prisma',
      branch: 'mission/k-compute-ci-render-hml-20261126', autoDeployTrigger: 'off',
      serviceDetails: { url: null },
    },
    credentialAccess: options.credentialAccess || ['vkb-lab/kaizen-prisma', 'kaizen-OS/kaizen-prisma'],
    deploys: [{
      id: 'dep-old', status: options.noLiveDeploy ? 'deactivated' : 'live',
      commit: { id: 'abc123oldcommit', message: 'old' },
      createdAt: '2026-12-01T00:00:00Z',
    }],
    requests: [],
    brokerRevoked: false,
    brokerRotated: false,
    lagOnce: null,
    patchCount: 0,
  };

  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const parsedBody = body ? JSON.parse(body) : undefined;
      state.requests.push({ method: req.method, path: url.pathname, body: parsedBody, auth: req.headers.authorization || null });
      const json = (status, data) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(data === undefined ? '' : JSON.stringify(data));
      };
      const p = url.pathname;

      // GitHub App / instalação (prova de identidade)
      if (p === '/github/app') return json(200, { id: 999, slug: options.appSlug || 'agencia-k-transition', owner: { login: 'kaizen-OS', type: 'Organization' } });
      if (p === '/github/app/installations' && req.method === 'GET') {
        return json(200, [{ id: 4242, account: { login: 'kaizen-OS', type: 'Organization' } }]);
      }
      const instMatch = p.match(/^\/github\/app\/installations\/(\d+)$/);
      if (instMatch && req.method === 'GET') {
        if (instMatch[1] === '186093496' && !options.brokerInstallationVisible) return json(404, { message: 'Not Found' });
        return json(200, {
          id: Number(instMatch[1]),
          account: { login: options.installationAccountLogin || 'kaizen-OS', type: options.installationAccountType || 'Organization' },
          permissions: options.installationPermissions || { contents: 'read', metadata: 'read' },
          repository_selection: 'selected',
        });
      }
      if (/^\/github\/app\/installations\/\d+\/access_tokens$/.test(p) && req.method === 'POST') {
        return json(201, { token: 'ghs_scopedsecret', expires_at: in2h() });
      }
      if (p === '/github/user') return json(200, { login: 'mock-user', type: 'User' });
      const orgInst = p.match(/^\/github\/orgs\/([^/]+)\/installation$/);
      if (orgInst) {
        if (orgInst[1] === 'kaizen-OS' && options.renderAppMissingKaizenOS) return json(404, { message: 'Not Found' });
        return json(200, { id: orgInst[1] === 'vkb-lab' ? 136626272 : 777000, repository_selection: 'all', account: { login: orgInst[1], type: 'Organization' } });
      }
      if (p === '/github/installation/repositories') {
        return json(200, {
          total_count: 1,
          repositories: [{
            id: 12345, full_name: 'kaizen-OS/kaizen-prisma', private: true, default_branch: 'main',
            html_url: 'https://github.com/kaizen-OS/kaizen-prisma',
            permissions: { metadata: true, contents: true },
          }],
        });
      }
      const repoMatch = p.match(/^\/github\/repos\/([^/]+)\/([^/]+)$/);
      if (repoMatch) return json(200, { id: 12345, full_name: `${repoMatch[1]}/${repoMatch[2]}`, private: true });
      if (/^\/github\/repos\/[^/]+\/[^/]+\/branches\/.+$/.test(p)) return json(200, { name: 'main', commit: { sha: 'def456newcommit' } });

      // Render
      if (p === '/render/v1/owners') return json(200, [{ owner: { id: 'tea-mock', name: 'mock', type: 'team' }, cursor: 'x' }]);
      if (p === '/render/v1/services' && req.method === 'GET') {
        return json(200, [{ service: state.service, cursor: 'x' }, { service: state.brokerService, cursor: 'y' }]);
      }
      if (p === `/render/v1/services/${BROKER_ID}` && req.method === 'GET') return json(200, state.brokerService);
      if (p === `/render/v1/services/${BROKER_ID}/deploys` && req.method === 'GET') {
        return json(200, [{ deploy: { id: 'dep-broker', status: 'live', commit: { id: 'brokercommit' } }, cursor: 'x' }]);
      }
      if (p === `/render/v1/services/${BROKER_ID}/env-vars`) {
        return json(200, [{ envVar: { key: 'RENDER_API_KEY', value: 'broker-env-value-must-not-leak' }, cursor: 'x' }]);
      }
      if (p === `/render/v1/services/${state.service.id}` && req.method === 'GET') {
        if (state.lagOnce) {
          const lagged = { ...state.service, branch: state.lagOnce };
          state.lagOnce = null;
          return json(200, lagged);
        }
        return json(200, state.service);
      }
      if (p === `/render/v1/services/${state.service.id}` && req.method === 'PATCH') {
        state.patchCount++;
        const apply = () => {
          const oldBranch = state.service.branch;
          state.service.repo = parsedBody.repo;
          state.service.branch = options.readbackDivergence && parsedBody.repo.includes('kaizen-OS')
            ? 'branch-divergente' : parsedBody.branch;
          state.service.autoDeployTrigger = parsedBody.autoDeployTrigger;
          if (options.readbackLag && state.patchCount === 1) state.lagOnce = oldBranch === parsedBody.branch ? 'branch-atrasada' : oldBranch;
        };
        if (options.patchErrorAfterApply && state.patchCount === 1) { apply(); return json(500, { message: 'mock: erro após aplicar PATCH' }); }
        apply();
        return json(200, state.service);
      }
      if (p === `/render/v1/services/${state.service.id}/deploys` && req.method === 'GET') {
        return json(200, state.deploys.map((deploy) => ({ deploy, cursor: 'x' })));
      }
      if (p === `/render/v1/services/${state.service.id}/deploys` && req.method === 'POST') {
        const fullName = state.service.repo.replace('https://github.com/', '');
        if (!state.credentialAccess.includes(fullName)) {
          return json(422, { message: `mock fiel: Git Credentials sem acesso a ${fullName}; deploy impossível (PATCH não troca credencial)` });
        }
        const deploy = {
          id: `dep-${state.deploys.length}`, status: options.deployStatus || 'live',
          commit: { id: options.deployCommit || parsedBody?.commitId || 'def456newcommit', message: 'new' },
          createdAt: new Date().toISOString(),
        };
        state.deploys.unshift(deploy);
        return json(201, deploy);
      }

      if (p === '/health') return json(200, { ok: true });

      // Broker MOCK (contrato do custodiante; broker real sem endpoint)
      if (p === '/broker/health') return options.brokerHealthEmpty ? json(200, undefined) : json(200, { ok: true, custody: 'mock', serviceId: BROKER_ID, consumer: 'kaizen-ci-broker', version: 'render-api-key-current', custodian: 'custodiante-mock' });
      if (p === '/broker/new-health') {
        return options.brokerNewHealthOk === false
          ? json(503, { ok: false })
          : options.brokerNewHealthAnonymous ? json(200, { ok: true }) : json(200, { ok: true, custody: 'mock-new', serviceId: BROKER_ID, consumer: 'kaizen-ci-broker', version: 'render-api-key-substitute', custodian: 'custodiante-mock' });
      }
      if (p === '/broker/rotate' && req.method === 'POST') {
        if (options.rotateError500) return json(500, { message: 'mock: erro incerto no rotate' });
        state.brokerRotated = true;
        return json(200, options.rotateNoNewHealth ? { rotated: true } : { rotated: true, newHealthUrl: `${base}/broker/new-health` });
      }
      if (p === '/broker/revoke' && req.method === 'POST') {
        state.brokerRevoked = true;
        return json(200, { revoked: true });
      }

      return json(404, { message: `mock: rota não encontrada ${req.method} ${p}` });
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  state.service.serviceDetails.url = `${base}/health`;

  // Fixtures de identidade/autorização (chaves efêmeras em tmp)
  const tmp = mkdtempSync(join(tmpdir(), 'agk-mock-'));
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const appKeyPath = join(tmp, 'app.pem');
  writeFileSync(appKeyPath, rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const gov = generateKeyPairSync('ed25519');
  const governancePrivateKeyPem = gov.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const govPubPath = join(tmp, 'governance.pub.pem');
  const governancePublicKeyPem = gov.publicKey.export({ type: 'spki', format: 'pem' });
  writeFileSync(govPubPath, governancePublicKeyPem);
  const cyber = generateKeyPairSync('ed25519');
  const cyberPrivateKeyPem = cyber.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const cyberPublicKeyPem = cyber.publicKey.export({ type: 'spki', format: 'pem' });
  const trustRoot = {
    governancePublicKey: governancePublicKeyPem,
    cyberPublicKey: cyberPublicKeyPem,
    cyberOpinion: { checkpointId: 7671830465, sha256: 'mock-cyber-opinion-hash' },
    anchorCustodian: 'custodiante-mock',
  };
  const trustRootPath = join(tmp, 'trust-root.json');
  const trustRootRaw = JSON.stringify(trustRoot, null, 2);
  writeFileSync(trustRootPath, trustRootRaw);
  const trustRootSha256 = createHash('sha256').update(trustRootRaw).digest('hex');
  const evidenceAnchorDir = join(tmp, 'evidence-anchor');

  const authDir = join(tmp, 'authorizations'); const attDir = join(tmp, 'attestations');
  const { mkdirSync } = await import('node:fs');
  mkdirSync(authDir); mkdirSync(attDir);
  const approvers = ['governanca', 'cyber'];
  const writeJson = (dir, name, obj) => { const path = join(dir, name); writeFileSync(path, JSON.stringify(obj, null, 2)); return path; };
  const binding = { workspaceId: 'tea-mock', identity: { appId: 999, installationId: 4242, accountLogin: 'kaizen-OS' } };
  const auth = (name, payload) => writeJson(authDir, name, countersignAuthorization(
    signAuthorization({ approvers, expiresAt: in2h(), executor: 'agencia-k-transition', recovery: { deploy: true }, cyberOpinion: { checkpointId: 7671830465, sha256: 'mock-cyber-opinion-hash' }, ...binding, ...payload }, governancePrivateKeyPem),
    cyberPrivateKeyPem, { checkpointId: 7671830465 }));
  auth('rebind-pilot-kaizen.json', {
    decisionId: 'MOCK-DEC-1', action: 'rebind', serviceId: PILOT_ID,
    from: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main' },
    to: { repo: 'https://github.com/kaizen-OS/kaizen-prisma', branch: 'main', gitCredentials: 'kaizen-OS', sha: 'def456newcommit' },
    deploy: true, revoke: false,
  });
  auth('rebind-pilot-back.json', {
    decisionId: 'MOCK-DEC-2', action: 'rebind', serviceId: PILOT_ID,
    from: { repo: 'https://github.com/kaizen-OS/kaizen-prisma', branch: 'main' },
    to: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main', gitCredentials: 'vkb-lab', sha: 'def456newcommit' },
    deploy: true, revoke: false,
  });
  auth('credentials-pilot.json', {
    decisionId: 'MOCK-DEC-3', action: 'credentials', serviceId: PILOT_ID,
    from: { repo: 'https://github.com/vkb-lab/kaizen-prisma', branch: 'main', gitCredentials: 'vkb-lab' },
    to: { repo: 'https://github.com/kaizen-OS/kaizen-prisma', branch: 'main', gitCredentials: 'kaizen-OS', sha: 'def456newcommit' },
    deploy: false, revoke: false,
  });
  auth('broker-rotate.json', { decisionId: 'MOCK-DEC-4', action: 'broker-rotate', serviceId: BROKER_ID, from: { credential: 'render-api-key-current' }, to: { credential: 'render-api-key-substitute' }, substitute: { workspaceId: 'tea-mock', consumer: 'kaizen-ci-broker', consumerServiceId: BROKER_ID, version: 'render-api-key-substitute', custodian: 'custodiante-mock', repoFullName: 'vkb-lab/kaizen-prisma', repoId: 12345 }, deploy: false, revoke: false });
  auth('broker-revoke.json', { decisionId: 'MOCK-DEC-5', action: 'broker-revoke', serviceId: BROKER_ID, from: { credential: 'render-api-key-current' }, to: { credential: 'render-api-key-revoked' }, substitute: { workspaceId: 'tea-mock', consumer: 'kaizen-ci-broker', consumerServiceId: BROKER_ID, version: 'render-api-key-substitute', custodian: 'custodiante-mock', repoFullName: 'vkb-lab/kaizen-prisma', repoId: 12345 }, deploy: false, revoke: true });

  const att = (name, payload) => writeJson(attDir, name, signAttestation({ actor: 'operador-dashboard-mock', at: new Date().toISOString(), expiresAt: in2h(), step: 'Dashboard > Settings do serviço > atualizar Git credentials', ...payload }, governancePrivateKeyPem));
  const bindingAtt = (over) => ({
    decisionId: 'MOCK-DEC-ATT', workspaceId: 'tea-mock', serviceId: PILOT_ID,
    repoId: 12345, repoFullName: 'kaizen-OS/kaizen-prisma', branch: 'main',
    credentialId: 'cred-kaizen-1', installationId: 777000,
    providerAccountId: 555, providerAccountLogin: 'kaizen-OS', providerAccountType: 'Organization',
    repositorySelection: 'selected', repoIncluded: true, repoAccess: 'read',
    previousCredentialId: 'cred-vkb-1', recoveryControl: true, ...over,
  });
  att('pilot-to-kaizen.json', { ...bindingAtt({}), fromCredential: 'vkb-lab', toCredential: 'kaizen-OS' });
  att('pilot-to-vkb.json', { ...bindingAtt({ repoFullName: 'vkb-lab/kaizen-prisma', credentialId: 'cred-vkb-1', previousCredentialId: 'cred-kaizen-1', providerAccountLogin: 'vkb-lab', providerAccountId: 556, installationId: 136626272 }), fromCredential: 'kaizen-OS', toCredential: 'vkb-lab' });
  att('pilot-binding.json', { ...bindingAtt({ workspaceId: 'tea-d8cu13jtqb8s739adr50', repoFullName: 'vkb-lab/kaizen-prisma', branch: 'mission/krepair-r2-media-scale-v1-hml-20261116', providerAccountLogin: 'identidade-independente-mock', providerAccountType: 'User', providerAccountId: 777, credentialId: 'cred-independente-1', installationId: 888000 }), fromCredential: 'vkb-lab', toCredential: 'identidade-independente-mock' });
  att('broker-substitute.json', { serviceId: BROKER_ID, fromCredential: 'render-api-key-current', toCredential: 'render-api-key-substitute', actor: 'custodiante-mock', step: 'rotação assistida da chave', ...{ consumer: 'kaizen-ci-broker', version: 'render-api-key-substitute', custodian: 'custodiante-mock' } });
  att('broker-revoked.json', { serviceId: BROKER_ID, fromCredential: 'render-api-key-current', toCredential: 'render-api-key-revoked', actor: 'custodiante-mock', step: 'revogação assistida da chave antiga' });

  const env = {
    ...process.env,
    RENDER_API_KEY: 'render-test-secret-key-123',
    RENDER_API_BASE: `${base}/render/v1`,
    GITHUB_TOKEN: 'ghs_testsecret',
    GITHUB_API_BASE: `${base}/github`,
    GITHUB_APP_ID: '999',
    GITHUB_APP_PRIVATE_KEY_PATH: appKeyPath,
    GITHUB_INSTALLATION_ID: '4242',
    GITHUB_IDENTITY_TYPE: 'github-app-installation',
    GOVERNANCE_PUBLIC_KEY_PATH: govPubPath,
    TRUST_ROOT_PATH: trustRootPath,
    TRUST_ROOT_SHA256: trustRootSha256,
    EVIDENCE_ANCHOR_DIR: evidenceAnchorDir,
    EVIDENCE_GENESIS_DECISION_ID: 'MOCK-GENESIS-1',
    AUTHORIZATION_DIR: authDir,
    ATTESTATION_DIR: attDir,
    RENDER_GITHUB_APP_JWT: 'mock-render-app-jwt',
    BROKER_HEALTH_URL: `${base}/broker/health`,
    BROKER_ROTATE_URL: `${base}/broker/rotate`,
    BROKER_REVOKE_URL: `${base}/broker/revoke`,
  };
  delete env.GITHUB_IDENTITY_LOGIN;
  delete env.BROKER_NEW_HEALTH_URL;
  delete env.BROKER_SUBSTITUTE_RENDER_API_KEY;
  delete env.BROKER_SUBSTITUTE_GITHUB_TOKEN;

  return {
    state, base, env, authDir, attDir, governancePrivateKeyPem, cyberPrivateKeyPem, trustRootPath, trustRootSha256, evidenceAnchorDir,
    signAuthorization: (payload) => signAuthorization({ approvers, expiresAt: in2h(), ...payload }, governancePrivateKeyPem),
    signAttestation: (payload) => signAttestation({ actor: 'operador-dashboard-mock', at: new Date().toISOString(), expiresAt: in2h(), ...payload }, governancePrivateKeyPem),
    writeJson,
    writes: () => state.requests.filter((r) => ['POST', 'PATCH', 'PUT', 'DELETE'].includes(r.method)),
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}

export function runCli(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env });
    let stdout = ''; let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), 30000);
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', reject);
    child.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}
