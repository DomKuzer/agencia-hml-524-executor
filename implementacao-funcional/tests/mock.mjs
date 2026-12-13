import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

export const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.mjs');

// Mock HTTP local GitHub + Render + broker, com estado e registro de chamadas.
// options: { readbackDivergence, deployStatus, brokerNewHealthOk }
export async function startMock(options = {}) {
  const state = {
    service: {
      id: 'srv-mock0000000000000000',
      name: 'kaizen-krepair-r2-hml-preview',
      type: 'web_service',
      ownerId: 'tea-mock',
      repo: 'https://github.com/vkb-lab/kaizen-prisma',
      branch: 'main',
      autoDeployTrigger: 'commit',
      serviceDetails: { url: null }, // preenchido com a URL do mock
    },
    deploys: [{
      id: 'dep-old', status: 'live',
      commit: { id: 'abc123oldcommit', message: 'old' },
      createdAt: '2026-12-01T00:00:00Z',
    }],
    requests: [],
    brokerRevoked: false,
    brokerRotated: false,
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
        res.end(JSON.stringify(data));
      };
      const p = url.pathname;

      // GitHub
      if (p === '/github/installation/repositories') {
        return json(200, {
          total_count: 1,
          repositories: [{
            full_name: 'kaizen-OS/kaizen-prisma', private: true, default_branch: 'main',
            html_url: 'https://github.com/kaizen-OS/kaizen-prisma',
            permissions: { metadata: true, contents: true },
          }],
        });
      }
      if (/^\/github\/repos\/[^/]+\/[^/]+$/.test(p)) return json(200, { full_name: 'kaizen-OS/kaizen-prisma' });
      if (/^\/github\/repos\/[^/]+\/[^/]+\/branches\/.+$/.test(p)) return json(200, { name: 'main', commit: { sha: 'def456newcommit' } });

      // Render
      if (p === '/render/v1/services' && req.method === 'GET') {
        return json(200, [{ service: state.service, cursor: 'x' }]);
      }
      if (p === `/render/v1/services/${state.service.id}` && req.method === 'GET') {
        return json(200, state.service);
      }
      if (p === `/render/v1/services/${state.service.id}` && req.method === 'PATCH') {
        state.service.repo = parsedBody.repo;
        state.service.branch = options.readbackDivergence && parsedBody.repo.includes('kaizen-OS')
          ? 'branch-divergente' : parsedBody.branch;
        state.service.autoDeployTrigger = parsedBody.autoDeployTrigger;
        return json(200, state.service);
      }
      if (p === `/render/v1/services/${state.service.id}/deploys` && req.method === 'GET') {
        return json(200, state.deploys.map((deploy) => ({ deploy, cursor: 'x' })));
      }
      if (p === `/render/v1/services/${state.service.id}/deploys` && req.method === 'POST') {
        const deploy = {
          id: `dep-${state.deploys.length}`, status: options.deployStatus || 'live',
          commit: { id: 'def456newcommit', message: 'new' },
          createdAt: new Date().toISOString(),
        };
        state.deploys.unshift(deploy);
        return json(201, deploy);
      }

      // Health do serviço
      if (p === '/health') return json(200, { ok: true });

      // Broker
      if (p === '/broker/health') return json(200, { ok: true, custody: 'mock' });
      if (p === '/broker/new-health') {
        return options.brokerNewHealthOk === false
          ? json(503, { ok: false })
          : json(200, { ok: true, custody: 'mock-new' });
      }
      if (p === '/broker/rotate' && req.method === 'POST') {
        state.brokerRotated = true;
        return json(200, { rotated: true, newHealthUrl: `${base}/broker/new-health` });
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

  const env = {
    ...process.env,
    RENDER_API_KEY: 'render-test-secret-key-123',
    RENDER_API_BASE: `${base}/render/v1`,
    GITHUB_TOKEN: 'ghs_testsecretinstallationtoken',
    GITHUB_API_BASE: `${base}/github`,
    BROKER_HEALTH_URL: `${base}/broker/health`,
    BROKER_ROTATE_URL: `${base}/broker/rotate`,
    BROKER_REVOKE_URL: `${base}/broker/revoke`,
  };
  delete env.GITHUB_IDENTITY_TYPE;
  delete env.GITHUB_IDENTITY_LOGIN;

  return {
    state, base, env,
    writes: () => state.requests.filter((r) => ['POST', 'PATCH', 'PUT', 'DELETE'].includes(r.method)),
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}

// Spawn assíncrono: o mock vive neste processo, spawnSync travaria o event loop.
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
