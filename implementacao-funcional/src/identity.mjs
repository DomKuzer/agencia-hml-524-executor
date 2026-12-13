// Guarda de identidade: automação nunca é conta pessoal, nunca Luciana.
// A identidade técnica é o GitHub App (instalação), não uma pessoa.
export function assertAutomationIdentity(cfg) {
  const type = (cfg.githubIdentityType || '').trim().toLowerCase();
  const login = (cfg.githubIdentityLogin || '').trim().toLowerCase();
  if (type === 'user') {
    throw new Error(
      'PERSONAL_IDENTITY_AS_AUTOMATION: GITHUB_IDENTITY_TYPE=user recusado. ' +
      'Automação deve usar GitHub App (instalação), nunca conta pessoal.',
    );
  }
  if (login.includes('luciana')) {
    throw new Error(
      'PERSONAL_IDENTITY_AS_AUTOMATION: identidade "luciana" recusada. ' +
      'Luciana é administrativa/excepcional, nunca automação.',
    );
  }
}
