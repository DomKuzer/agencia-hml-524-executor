import { readFileSync, existsSync } from 'node:fs';

// Config de alvos: JSON sem segredos. Qualquer campo sensível com valor
// aborta — segredo só via env/broker, nunca em arquivo.
const SECRET_KEY_RE = /(token|password|passwd|secret|api[_-]?key|private[_-]?key|credential)/i;
// Campos nominais de Git Credentials (login da conta, não segredo).
const NON_SECRET_KEYS = new Set(['gitCredentials', 'gitCredentialsAtual', 'toCredential', 'fromCredential']);

export function assertNoSecretsInConfig(obj, path = '') {
  if (obj == null || typeof obj !== 'object') return;
  for (const [key, value] of Object.entries(obj)) {
    const here = path ? `${path}.${key}` : key;
    if (!NON_SECRET_KEYS.has(key) && SECRET_KEY_RE.test(key) && typeof value === 'string' && value.trim() !== '') {
      throw new Error(`CONFIG_SECRET_FORBIDDEN: campo sensível com valor em ${here}. Segredos só via env/broker.`);
    }
    if (typeof value === 'string' && /\b(gh[pousr]_|github_pat_|-----BEGIN)/.test(value)) {
      throw new Error(`CONFIG_SECRET_FORBIDDEN: padrão de segredo em ${here}.`);
    }
    assertNoSecretsInConfig(value, here);
  }
}

export function loadConfig(configPath) {
  if (!configPath) return { services: [] };
  if (!existsSync(configPath)) throw new Error(`Config não encontrada: ${configPath}`);
  const parsed = JSON.parse(readFileSync(configPath, 'utf8'));
  assertNoSecretsInConfig(parsed);
  if (!Array.isArray(parsed.services)) parsed.services = [];
  return parsed;
}

export function findTarget(config, serviceRef) {
  if (!config || !serviceRef) return null;
  return config.services.find((s) => s.name === serviceRef || (s.id && s.id === serviceRef)) || null;
}

export function envConfig(env = process.env) {
  return {
    renderApiKey: env.RENDER_API_KEY || '',
    renderApiBase: (env.RENDER_API_BASE || 'https://api.render.com/v1').replace(/\/$/, ''),
    renderOwnerId: env.RENDER_OWNER_ID || '',
    githubToken: env.GITHUB_TOKEN || '',
    githubApiBase: (env.GITHUB_API_BASE || 'https://api.github.com').replace(/\/$/, ''),
    githubAppId: env.GITHUB_APP_ID || '',
    githubAppPrivateKeyPath: env.GITHUB_APP_PRIVATE_KEY_PATH || '',
    githubInstallationId: env.GITHUB_INSTALLATION_ID || '',
    githubIdentityType: env.GITHUB_IDENTITY_TYPE || '',
    githubIdentityLogin: env.GITHUB_IDENTITY_LOGIN || env.GITHUB_LOGIN || '',
    brokerHealthUrl: env.BROKER_HEALTH_URL || '',
    brokerRotateUrl: env.BROKER_ROTATE_URL || '',
    brokerRevokeUrl: env.BROKER_REVOKE_URL || '',
    brokerNewHealthUrl: env.BROKER_NEW_HEALTH_URL || '',
    brokerToken: env.BROKER_TOKEN || '',
    authorizationPath: env.AUTHORIZATION_PATH || '',
    authorizationDir: env.AUTHORIZATION_DIR || '',
    attestationPath: env.ATTESTATION_PATH || '',
    attestationDir: env.ATTESTATION_DIR || '',
    governancePublicKey: env.GOVERNANCE_PUBLIC_KEY || '',
    governancePublicKeyPath: env.GOVERNANCE_PUBLIC_KEY_PATH || '',
    // Raiz de confiança fixada fora do executor (VKB/Cyber convergência
    // #2): arquivo do custodiante + fingerprint SHA-256 publicado em
    // checkpoint imutável da PR #524 (Event Bridge One). Sem pin, sem live.
    trustRootPath: env.TRUST_ROOT_PATH || '',
    trustRootSha256: env.TRUST_ROOT_SHA256 || '',
    // Journal/âncora externa sob custodiante independente (#5): diretório
    // separado do recibo; genesis só com decisão autorizada registrada.
    evidenceAnchorDir: env.EVIDENCE_ANCHOR_DIR || '',
    evidenceGenesisDecisionId: env.EVIDENCE_GENESIS_DECISION_ID || '',
    executorId: env.EXECUTOR_ID || 'agencia-k-transition',
    githubRepositoryIds: (env.GITHUB_REPOSITORY_IDS || '').split(',').map((x) => x.trim()).filter(Boolean).map(Number),
    expectedOwnerId: env.EXPECTED_OWNER_ID || env.RENDER_OWNER_ID || '',
    substituteRenderApiKey: env.BROKER_SUBSTITUTE_RENDER_API_KEY || '',
    substituteGithubToken: env.BROKER_SUBSTITUTE_GITHUB_TOKEN || '',
    substituteGithubRepo: env.BROKER_SUBSTITUTE_GITHUB_REPO || '',
    renderGithubAppJwt: env.RENDER_GITHUB_APP_JWT || '',
    receiptPath: env.RECEIPT_PATH || 'agencia-k-receipts.jsonl',
  };
}
