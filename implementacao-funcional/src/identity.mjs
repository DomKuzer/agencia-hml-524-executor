import { GitHubClient, READ_ONLY_PERMISSIONS } from './github.mjs';

// Guarda de identidade: automação nunca é conta pessoal, nunca Luciana.
// assertAutomationIdentity é só a barreira de env; a prova é
// proveIdentity() via GitHub API (GET /app + instalação + mint escopado).
export function assertAutomationIdentity(cfg) {
  const type = (cfg.githubIdentityType || '').trim().toLowerCase();
  const login = (cfg.githubIdentityLogin || '').trim().toLowerCase();
  if (type === 'user') {
    throw new Error('PERSONAL_IDENTITY_AS_AUTOMATION: GITHUB_IDENTITY_TYPE=user recusado. Automação deve usar GitHub App (instalação), nunca conta pessoal.');
  }
  if (login.includes('luciana')) {
    throw new Error('PERSONAL_IDENTITY_AS_AUTOMATION: identidade "luciana" recusada. Luciana é administrativa/excepcional, nunca automação.');
  }
}

// PAT clássico/fine-grained, OAuth e user-to-server. Instalação = ghs_*.
export function isPersonalToken(token) {
  return /^(ghp_|github_pat_|gho_|ghu_)/.test(String(token || ''));
}

function assertNotLuciana(value, what) {
  if (String(value || '').toLowerCase().includes('luciana')) {
    throw new Error(`PERSONAL_IDENTITY_AS_AUTOMATION: ${what} "${value}" recusado. Luciana é administrativa/excepcional, nunca automação.`);
  }
}

// Prova institucional (live): token pessoal recusado mesmo se env mentir;
// GET /app (slug/id/owner); GET instalação (conta Organization, permissões
// só leitura, repository_selection); mint escopado repository_ids +
// permissions read substituindo qualquer token de env. Sem App, sem prova:
// ghs_* solto não prova App/instalação/conta emissora.
export async function proveIdentity({ cfg, http, github = null, repositoryIds = null }) {
  assertAutomationIdentity(cfg);
  if (cfg.githubToken && isPersonalToken(cfg.githubToken)) {
    throw new Error('PERSONAL_TOKEN_AS_AUTOMATION: GITHUB_TOKEN tem prefixo de token pessoal (ghp_/github_pat_/gho_/ghu_). Recusado mesmo com GITHUB_IDENTITY_TYPE declarando App.');
  }
  const gh = github || new GitHubClient(cfg, http);
  if (!gh.hasAppCredentials()) {
    throw new Error('IDENTITY_NOT_PROVEN: live exige GitHub App (GITHUB_APP_ID+GITHUB_APP_PRIVATE_KEY_PATH+GITHUB_INSTALLATION_ID) para provar identidade via GET /app + instalação. Token solto/autodeclaração de env não prova identidade institucional.');
  }
  const app = await gh.getApp();
  assertNotLuciana(app.slug, 'app slug');
  assertNotLuciana(app.owner?.login, 'app owner');
  const installationId = await gh.resolveInstallationId();
  const installation = await gh.getInstallation(installationId);
  const account = installation.account || {};
  assertNotLuciana(account.login, 'installation account');
  if (account.type !== 'Organization') {
    throw new Error(`IDENTITY_NOT_INSTITUTIONAL: instalação ${installationId} está em conta tipo "${account.type}" (${account.login}); exigido Organization.`);
  }
  const permissions = installation.permissions || {};
  const writable = Object.entries(permissions).filter(([, v]) => v === 'write' || v === 'admin').map(([k]) => k);
  if (writable.length) {
    throw new Error(`IDENTITY_OVERPRIVILEGED: instalação tem permissões de escrita (${writable.join(',')}); automação de transição é somente leitura.`);
  }
  const scopedIds = repositoryIds ?? cfg.githubRepositoryIds ?? [];
  await gh.mintScopedToken({ repositoryIds: scopedIds, permissions: READ_ONLY_PERMISSIONS });
  return {
    github: gh,
    proof: {
      appId: app.id ?? null, appSlug: app.slug ?? null, appOwner: app.owner?.login ?? null,
      installationId: Number(installationId), accountLogin: account.login ?? null,
      accountType: account.type ?? null, permissions,
      repositorySelection: installation.repository_selection ?? null,
      tokenSource: gh.tokenSource, scopedRepositoryIds: scopedIds,
      scopedPermissions: READ_ONLY_PERMISSIONS,
    },
  };
}

// Fail-closed em live (VKB #2): owner esperado é obrigatório e o
// ownerId lido do serviço tem de existir e conferir. resolveService
// por ID/nome sozinho não valida dono.
export function assertExpectedOwner(cfg, service, expectedOwnerId = '', { required = false } = {}) {
  const expected = expectedOwnerId || cfg.expectedOwnerId || '';
  if (required && !expected) {
    throw new Error('RENDER_OWNER_REQUIRED: live exige owner/workspace esperado (--expected-owner-id, EXPECTED_OWNER_ID ou workspaceId da autorização). STOP.');
  }
  if (expected && !service.ownerId) {
    throw new Error(`RENDER_OWNER_UNKNOWN: serviço ${service.id} sem ownerId na leitura; não dá para validar dono. STOP.`);
  }
  if (expected && service.ownerId !== expected) {
    throw new Error(`RENDER_OWNER_MISMATCH: serviço ${service.id} pertence a ${service.ownerId}, esperado ${expected}. STOP.`);
  }
  return expected || null;
}
