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
      installationId: Number(installationId), accountId: account.id ?? null, accountLogin: account.login ?? null,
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

// Identidade NATIVA Render/GitHub do piloto (convergência #1): o repo
// do piloto é privado de owner User (vkb-lab) — exigir Organization na
// app própria não resolve nem prova binding Render. A qualificação é
// por identidade REAL atestada no painel: conta do provedor (id/login/
// tipo, User elegível se independente e nominal), credential ID,
// installation ID da app oficial, repo ID, acesso exato read, seleção
// incluindo o repo e controle da recuperação. Nome de org sozinho,
// baseline ou mint de app própria NÃO qualificam.
export function validateNativeIdentity(binding = {}, { allowLogin = null } = {}) {
  const errors = [];
  const login = String(binding.providerAccountLogin || '').toLowerCase();
  if (!binding.providerAccountId) errors.push('providerAccountId ausente');
  if (!login) errors.push('providerAccountLogin ausente');
  if (login.includes('luciana')) errors.push('identidade Luciana recusada (nunca automação)');
  if (login === 'vkb-lab' && allowLogin !== 'vkb-lab') errors.push('identidade alvo é a atual (vkb-lab): não é identidade independente');
  if (!['User', 'Organization'].includes(binding.providerAccountType)) errors.push(`providerAccountType ${binding.providerAccountType || '(ausente)'} inválido`);
  if (!binding.credentialId) errors.push('credentialId (Git Deployment Credential real) ausente');
  if (!binding.installationId) errors.push('installationId da Render GitHub App ausente');
  if (!binding.repoId) errors.push('repoId ausente');
  if (binding.repoAccess !== 'read') errors.push(`repoAccess ${binding.repoAccess || '(ausente)'} ≠ read`);
  if (!['selected', 'all'].includes(binding.repositorySelection)) errors.push('repositorySelection deve ser selected|all com inclusão do repo provada');
  if (binding.repositorySelection === 'selected' && binding.repoIncluded !== true) errors.push('selected sem repoIncluded=true provado no painel');
  if (binding.recoveryControl !== true) errors.push('recoveryControl não comprovado');
  if (!binding.previousCredentialId) errors.push('previousCredentialId ausente (vínculo anterior deve permanecer disponível)');
  if (binding.previousCredentialId && binding.previousCredentialId === binding.credentialId) errors.push('credentialId igual ao anterior: nenhuma troca');
  return { ok: errors.length === 0, errors };
}
