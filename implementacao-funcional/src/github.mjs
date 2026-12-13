import { readFileSync } from 'node:fs';
import { createSign } from 'node:crypto';

// GitHub App: JWT RS256 (chave privada lida do caminho em env, nunca
// gravada/logada) -> token de instalação de curta duração, só em memória.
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

export class GitHubClient {
  constructor(cfg, http) {
    this.cfg = cfg;
    this.http = http;
    this.token = cfg.githubToken || '';
    this.tokenSource = this.token ? 'env:GITHUB_TOKEN' : null;
  }

  async ensureToken() {
    if (this.token) return this.token;
    const { githubAppId, githubAppPrivateKeyPath, githubInstallationId, githubApiBase } = this.cfg;
    if (!githubAppId || !githubAppPrivateKeyPath) return '';
    const privateKeyPem = readFileSync(githubAppPrivateKeyPath, 'utf8');
    const jwt = mintAppJwt({ appId: githubAppId, privateKeyPem });
    let installationId = githubInstallationId;
    if (!installationId) {
      const { data } = await this.http.get(`${githubApiBase}/app/installations`, { token: jwt });
      if (!Array.isArray(data) || data.length !== 1) {
        throw new Error(`Esperada exatamente 1 instalação do GitHub App, encontradas ${Array.isArray(data) ? data.length : '?'}; defina GITHUB_INSTALLATION_ID.`);
      }
      installationId = data[0].id;
    }
    const { data } = await this.http.post(
      `${githubApiBase}/app/installations/${installationId}/access_tokens`,
      { token: jwt, body: {} },
    );
    if (!data || !data.token) throw new Error('Mint de token de instalação não retornou token.');
    this.token = data.token; // só memória; redact() cobre logs/erros via padrões gh*
    this.tokenSource = `github-app-installation:${installationId}`;
    return this.token;
  }

  async listInstallationRepositories() {
    const token = await this.ensureToken();
    if (!token) return null;
    const { data } = await this.http.get(
      `${this.cfg.githubApiBase}/installation/repositories?per_page=100`,
      { token },
    );
    const repos = Array.isArray(data) ? data : (data.repositories || []);
    return repos.map((r) => ({
      fullName: r.full_name,
      private: Boolean(r.private),
      defaultBranch: r.default_branch || null,
      htmlUrl: r.html_url || null,
      permissions: r.permissions || null,
    }));
  }

  async getRepo(owner, repo) {
    const token = await this.ensureToken();
    const { data } = await this.http.get(`${this.cfg.githubApiBase}/repos/${owner}/${repo}`, { token });
    return data;
  }

  async getBranch(owner, repo, branch) {
    const token = await this.ensureToken();
    const { data } = await this.http.get(
      `${this.cfg.githubApiBase}/repos/${owner}/${repo}/branches/${encodeURIComponent(branch)}`,
      { token },
    );
    return data;
  }
}

// Extrai owner/repo de https://github.com/owner/repo(.git)
export function parseGitHubRepoUrl(url) {
  const m = String(url || '').match(/^https:\/\/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?\/?$/i);
  return m ? { owner: m[1], repo: m[2] } : null;
}
