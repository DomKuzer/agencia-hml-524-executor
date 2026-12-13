import { readFileSync } from 'node:fs';
import { createSign } from 'node:crypto';

// GitHub App: JWT RS256 (chave privada lida do caminho em env, nunca
// gravada/logada) -> token de instalação de curta duração, só em memória.
// Mint ESCOPADO: repository_ids + permissions read (contents/metadata).
function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

export function mintAppJwt({ appId, privateKeyPem, nowSeconds = Math.floor(Date.now() / 1000) }) {
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64url(JSON.stringify({ iat: nowSeconds - 60, exp: nowSeconds + 540, iss: String(appId) }));
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  const signature = signer.sign(privateKeyPem).toString('base64url');
  return `${header}.${payload}.${signature}`;
}

export const READ_ONLY_PERMISSIONS = { contents: 'read', metadata: 'read' };

export class GitHubClient {
  constructor(cfg, http) {
    this.cfg = cfg;
    this.http = http;
    this.token = cfg.githubToken || '';
    this.tokenSource = this.token ? 'env:GITHUB_TOKEN' : null;
    this.appJwtCache = null;
  }

  hasAppCredentials() {
    return Boolean(this.cfg.githubAppId && this.cfg.githubAppPrivateKeyPath);
  }

  appJwt() {
    if (!this.hasAppCredentials()) return null;
    if (!this.appJwtCache) {
      const privateKeyPem = readFileSync(this.cfg.githubAppPrivateKeyPath, 'utf8');
      this.appJwtCache = mintAppJwt({ appId: this.cfg.githubAppId, privateKeyPem });
    }
    return this.appJwtCache;
  }

  // GET /app (JWT): prova slug/id/owner do App — não autodeclaração de env.
  async getApp() {
    const jwt = this.appJwt();
    if (!jwt) throw new Error('IDENTITY_NOT_PROVEN: sem GITHUB_APP_ID+GITHUB_APP_PRIVATE_KEY_PATH para GET /app.');
    const { data } = await this.http.get(`${this.cfg.githubApiBase}/app`, { token: jwt });
    return data;
  }

  async listAppInstallations() {
    const jwt = this.appJwt();
    if (!jwt) throw new Error('IDENTITY_NOT_PROVEN: sem credenciais de App para listar instalações.');
    const { data } = await this.http.get(`${this.cfg.githubApiBase}/app/installations`, { token: jwt });
    return data;
  }

  // GET /app/installations/{id} (JWT): conta, tipo, permissões, seleção.
  async getInstallation(installationId) {
    const jwt = this.appJwt();
    if (!jwt) throw new Error('IDENTITY_NOT_PROVEN: sem credenciais de App para GET instalação.');
    const { data } = await this.http.get(
      `${this.cfg.githubApiBase}/app/installations/${installationId}`, { token: jwt },
    );
    return data;
  }

  async resolveInstallationId() {
    if (this.cfg.githubInstallationId) return this.cfg.githubInstallationId;
    const data = await this.listAppInstallations();
    if (!Array.isArray(data) || data.length !== 1) {
      throw new Error(`Esperada exatamente 1 instalação do GitHub App, encontradas ${Array.isArray(data) ? data.length : '?'}; defina GITHUB_INSTALLATION_ID.`);
    }
    return data[0].id;
  }

  // Mint escopado: repository_ids (quando conhecidos) + permissions read.
  async mintScopedToken({ repositoryIds = [], permissions = READ_ONLY_PERMISSIONS } = {}) {
    const jwt = this.appJwt();
    if (!jwt) throw new Error('IDENTITY_NOT_PROVEN: mint exige credenciais de GitHub App.');
    const installationId = await this.resolveInstallationId();
    const body = { permissions };
    if (repositoryIds && repositoryIds.length) body.repository_ids = repositoryIds;
    const { data } = await this.http.post(
      `${this.cfg.githubApiBase}/app/installations/${installationId}/access_tokens`,
      { token: jwt, body },
    );
    if (!data || !data.token) throw new Error('Mint de token de instalação não retornou token.');
    this.token = data.token; // só memória
    this.tokenSource = `github-app-installation:${installationId}`;
    this.scopedRepositoryIds = repositoryIds || [];
    this.scopedPermissions = permissions;
    return this.token;
  }

  // Leitura comum: token de env se houver; senão mint escopado via App.
  // O caminho LIVE não usa isto sem prova: proveIdentity() minta escopado
  // explicitamente e substitui o token (ver identity.mjs).
  async ensureToken() {
    if (this.token) return this.token;
    if (this.hasAppCredentials()) {
      return this.mintScopedToken({ repositoryIds: this.cfg.githubRepositoryIds || [] });
    }
    return '';
  }

  async listInstallationRepositories(tokenOverride) {
    const token = tokenOverride || await this.ensureToken();
    if (!token) return null;
    const { data } = await this.http.get(
      `${this.cfg.githubApiBase}/installation/repositories?per_page=100`,
      { token },
    );
    const repos = Array.isArray(data) ? data : (data.repositories || []);
    return repos.map((r) => ({
      id: r.id ?? null,
      fullName: r.full_name,
      private: Boolean(r.private),
      defaultBranch: r.default_branch || null,
      htmlUrl: r.html_url || null,
      permissions: r.permissions || null,
    }));
  }

  async getRepo(owner, repo, tokenOverride) {
    const token = tokenOverride || await this.ensureToken();
    const { data } = await this.http.get(`${this.cfg.githubApiBase}/repos/${owner}/${repo}`, { token });
    return data;
  }

  async getBranch(owner, repo, branch, tokenOverride) {
    const token = tokenOverride || await this.ensureToken();
    const { data } = await this.http.get(
      `${this.cfg.githubApiBase}/repos/${owner}/${repo}/branches/${encodeURIComponent(branch)}`,
      { token },
    );
    return data;
  }

  // GET /user só para DETECTAR token pessoal (nunca para operar).
  async getUser(token) {
    const { data } = await this.http.get(`${this.cfg.githubApiBase}/user`, { token });
    return data;
  }
}

// Extrai owner/repo de https://github.com/owner/repo(.git)
export function parseGitHubRepoUrl(url) {
  const m = String(url || '').match(/^https:\/\/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?\/?$/i);
  return m ? { owner: m[1], repo: m[2] } : null;
}
