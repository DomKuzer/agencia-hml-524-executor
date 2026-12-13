// Render API (fatos verificados em docs):
// PATCH /v1/services/{id} {repo, branch, autoDeployTrigger} NÃO deploya;
// deploy é POST /v1/services/{id}/deploys {clearCache} separado.
export function normalizeRepo(url) {
  return String(url || '').trim().replace(/\/$/, '').replace(/\.git$/i, '').toLowerCase();
}

// Campo de Git Credentials SE a API expuser no raw (a doc pública não
// garante): captura qualquer variante conhecida p/ prova de readback.
export function extractGitCredential(raw) {
  const s = raw && raw.service ? raw.service : raw;
  if (!s) return { exposed: false, value: null, field: null };
  const candidates = [
    ['gitCredentials', s.gitCredentials], ['gitCredential', s.gitCredential],
    ['gitCredentialsId', s.gitCredentialsId], ['credential', s.credential],
    ['serviceDetails.gitCredentials', s.serviceDetails?.gitCredentials],
  ];
  for (const [field, v] of candidates) {
    if (v == null || v === '') continue;
    const value = typeof v === 'string' ? v : (v.login || v.accountLogin || v.name || v.id || null);
    if (value) return { exposed: true, value: String(value), field };
  }
  return { exposed: false, value: null, field: null };
}

export function serviceView(raw) {
  const s = raw && raw.service ? raw.service : raw;
  if (!s) return null;
  const details = s.serviceDetails || {};
  return {
    id: s.id,
    name: s.name,
    type: s.type || null,
    ownerId: s.ownerId || null,
    repo: s.repo || null,
    branch: s.branch || null,
    autoDeployTrigger: s.autoDeployTrigger ?? (s.autoDeploy === 'yes' ? 'commit' : s.autoDeploy === 'no' ? 'off' : null),
    url: details.url || s.url || null,
    suspended: s.suspended || null,
    gitCredential: extractGitCredential(s),
    raw: s,
  };
}

export class RenderClient {
  constructor(cfg, http) {
    this.cfg = cfg;
    this.http = http;
  }

  requireKey() {
    if (!this.cfg.renderApiKey) throw new Error('RENDER_API_KEY ausente (env). Nenhuma chamada Render sem ela.');
  }

  async listServices(ownerId) {
    this.requireKey();
    const params = new URLSearchParams({ limit: '100' });
    const owner = ownerId || this.cfg.renderOwnerId;
    if (owner) params.set('ownerId', owner);
    const { data } = await this.http.get(`${this.cfg.renderApiBase}/services?${params}`, { token: this.cfg.renderApiKey });
    const items = Array.isArray(data) ? data : (data.services || []);
    return items.map(serviceView).filter(Boolean);
  }

  async getService(id) {
    this.requireKey();
    const { data } = await this.http.get(`${this.cfg.renderApiBase}/services/${encodeURIComponent(id)}`, { token: this.cfg.renderApiKey });
    return serviceView(data);
  }

  async resolveService(ref, ownerId) {
    if (/^srv-/.test(ref)) return this.getService(ref);
    const services = await this.listServices(ownerId);
    const matches = services.filter((s) => s.name === ref);
    if (matches.length === 0) throw new Error(`Serviço Render não encontrado pelo nome: ${ref}`);
    if (matches.length > 1) throw new Error(`Nome ambíguo no Render (${matches.length} serviços): ${ref}. Use o ID srv-*.`);
    // GET individual para estado autoritativo
    return this.getService(matches[0].id);
  }

  // PATCH repo/branch/autoDeployTrigger. Não dispara deploy.
  async patchServiceGit(id, { repo, branch, autoDeployTrigger }) {
    this.requireKey();
    const body = { repo, branch, autoDeployTrigger };
    const { data } = await this.http.patch(
      `${this.cfg.renderApiBase}/services/${encodeURIComponent(id)}`,
      { token: this.cfg.renderApiKey, body },
    );
    return serviceView(data);
  }

  async listDeploys(id, limit = 5) {
    this.requireKey();
    const { data } = await this.http.get(
      `${this.cfg.renderApiBase}/services/${encodeURIComponent(id)}/deploys?limit=${limit}`,
      { token: this.cfg.renderApiKey },
    );
    const items = Array.isArray(data) ? data : (data.deploys || []);
    return items.map((item) => {
      const d = item && item.deploy ? item.deploy : item;
      return {
        id: d.id,
        status: d.status,
        commitId: d.commit?.id || null,
        commitMessage: d.commit?.message || null,
        createdAt: d.createdAt || null,
        finishedAt: d.finishedAt || null,
      };
    });
  }

  // Somente NOMES das env vars (presença), valores descartados na origem.
  async listEnvVarNames(id, apiKeyOverride) {
    const key = apiKeyOverride || this.cfg.renderApiKey;
    if (!key) throw new Error('RENDER_API_KEY ausente (env).');
    const { data } = await this.http.get(
      `${this.cfg.renderApiBase}/services/${encodeURIComponent(id)}/env-vars?limit=100`,
      { token: key },
    );
    const items = Array.isArray(data) ? data : (data.envVars || []);
    return items.map((item) => (item.envVar ? item.envVar.key : item.key)).filter(Boolean);
  }

  async listOwners(apiKeyOverride) {
    const key = apiKeyOverride || this.cfg.renderApiKey;
    if (!key) throw new Error('RENDER_API_KEY ausente (env).');
    const { data } = await this.http.get(`${this.cfg.renderApiBase}/owners?limit=100`, { token: key });
    const items = Array.isArray(data) ? data : (data.owners || []);
    return items.map((item) => { const o = item.owner || item; return { id: o.id, name: o.name || null, type: o.type || null }; });
  }

  // commitId: SHA exato a deployar (api-docs.render.com/reference/
  // create-deploy). Forward e rollback SEMPRE fixam o SHA — nunca
  // "latest da branch", que pode ter mudado entre captura e deploy.
  async createDeploy(id, { clearCache = 'do_not_clear', commitId = null } = {}) {
    this.requireKey();
    const body = { clearCache };
    if (commitId) body.commitId = commitId;
    const { data } = await this.http.post(
      `${this.cfg.renderApiBase}/services/${encodeURIComponent(id)}/deploys`,
      { token: this.cfg.renderApiKey, body },
    );
    const d = data && data.deploy ? data.deploy : data;
    return { id: d.id, status: d.status };
  }
}

export const DEPLOY_SUCCESS = new Set(['live']);
export const DEPLOY_FAILURE = new Set([
  'build_failed', 'update_failed', 'canceled', 'cancelled',
  'pre_deploy_failed', 'deactivated', 'failed',
]);
