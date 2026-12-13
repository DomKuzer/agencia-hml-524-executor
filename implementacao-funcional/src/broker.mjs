import { assertAutomationIdentity, proveIdentity } from './identity.mjs';
import { appendReceipt } from './receipt.mjs';
import { findAttestation, loadArtifacts, loadPublicKey, requireAuthorization } from './authorization.mjs';
import { RenderClient } from './render.mjs';
import { GitHubClient, parseGitHubRepoUrl } from './github.mjs';

// Broker real × mock (fatos PR #524):
// - kaizen-ci-broker (srv-dc40tfgu01pc73ei3sl0) é worker Docker real mas
//   ocioso (sleep infinity), único com env RENDER_API_KEY (por nome;
//   origem histórica Restricted kaizen-ci-sandbox-hml, atual NÃO
//   certificada), GitHub App homônima instalação 186093496.
// - NENHUM endpoint HTTP/URL/health do broker real foi publicado. O
//   contrato BROKER_*_URL abaixo é MOCK/contrato do custodiante — nunca
//   endpoint real inventado. Adaptador real = somente leitura via Render
//   API + verificação GitHub quando o token permite.
// - Rotação/revogação da chave = passo assistido do custodiante com
//   recibo assinado; substituto verificado por teste funcional ANTES de
//   revogar. Health antigo NUNCA conta como substituto; substituto não
//   verificado = STOP com exit ≠ 0.
export const BROKER_REAL = {
  serviceName: 'kaizen-ci-broker',
  serviceId: 'srv-dc40tfgu01pc73ei3sl0',
  githubAppInstallationId: 186093496,
  endpointPublished: false,
  note: 'Serviço real existe (worker Docker ocioso, sleep infinity) mas SEM endpoint HTTP/URL/health publicado. BROKER_*_URL é contrato MOCK/do custodiante, não endpoint real.',
};

// Health estrito E com identidade (VKB #4): 2xx/{ok:true} anônimo NÃO
// verifica nada. Exige serviceId+consumer+version+custodian no corpo;
// com `expected`, todos têm de conferir com o substituto autorizado.
export async function brokerHealth(cfg, http, urlOverride, expected = null) {
  const url = urlOverride || cfg.brokerHealthUrl;
  if (!url) return { configured: false, ok: false, contract: 'MOCK', note: 'BROKER_HEALTH_URL ausente: custódia não verificável por esta ferramenta (broker real sem endpoint publicado).' };
  try {
    const { status, data } = await http.get(url, { token: cfg.brokerToken || undefined, timeoutMs: 10000 });
    const identity = (data && typeof data === 'object')
      ? { serviceId: data.serviceId || null, consumer: data.consumer || null, version: data.version || null, custodian: data.custodian || null }
      : { serviceId: null, consumer: null, version: null, custodian: null };
    const hasIdentity = Boolean(identity.serviceId && identity.consumer && identity.version && identity.custodian);
    const matches = !expected || (identity.serviceId === BROKER_REAL.serviceId
      && identity.consumer === expected.consumer && identity.version === expected.version
      && identity.custodian === expected.custodian);
    const ok = status >= 200 && status < 300 && data != null && typeof data === 'object' && data.ok === true && hasIdentity && matches;
    return { configured: true, url, status, ok, contract: 'MOCK-UNVERIFIED', identity, data: typeof data === 'object' ? data : undefined, note: ok ? undefined : 'health exige 2xx {ok:true} COM identidade (serviceId/consumer/version/custodian) conferindo com o substituto autorizado; 2xx anônimo não verifica' };
  } catch (err) {
    return { configured: true, url, ok: false, contract: 'MOCK-UNVERIFIED', error: err.message };
  }
}

// Adaptador REAL somente-leitura: status/deploys do serviço broker via
// Render API, presença (só nome) de RENDER_API_KEY, e instalação GitHub
// 186093496 quando o JWT do App permite conferir.
export async function brokerRealStatus({ cfg, http }) {
  const out = { ...BROKER_REAL, readOnly: true, render: null, githubInstallation: null };
  const render = new RenderClient(cfg, http);
  try {
    const svc = await render.getService(BROKER_REAL.serviceId);
    const deploys = await render.listDeploys(BROKER_REAL.serviceId, 3).catch((e) => [{ error: e.message }]);
    let envNames = null; let renderApiKeyPresent = null;
    try {
      envNames = await render.listEnvVarNames(BROKER_REAL.serviceId);
      renderApiKeyPresent = envNames.includes('RENDER_API_KEY');
    } catch (e) { envNames = { error: e.message }; }
    out.render = {
      id: svc.id, name: svc.name, type: svc.type, repo: svc.repo, branch: svc.branch,
      suspended: svc.suspended, url: svc.url, deploys,
      envVarNames: Array.isArray(envNames) ? envNames : undefined,
      renderApiKeyPresent, renderApiKeyValue: 'nunca lido/exibido',
    };
  } catch (err) {
    out.render = { error: err.message, note: 'leitura Render indisponível (chave/escopo); nada inventado' };
  }
  const gh = new GitHubClient(cfg, http);
  if (gh.hasAppCredentials()) {
    try {
      const inst = await gh.getInstallation(BROKER_REAL.githubAppInstallationId);
      out.githubInstallation = { id: inst.id, account: inst.account?.login, accountType: inst.account?.type, repositorySelection: inst.repository_selection, verified: true };
    } catch (err) {
      out.githubInstallation = { id: BROKER_REAL.githubAppInstallationId, verified: false, note: `JWT do App configurado não confere a instalação do broker (esperado: é outro App): ${err.message}` };
    }
  } else {
    out.githubInstallation = { id: BROKER_REAL.githubAppInstallationId, verified: false, note: 'sem credenciais de App para conferir via GitHub API; baseline do checkpoint' };
  }
  return out;
}

// Substituto verificado por teste FUNCIONAL: nova chave lê o workspace
// Render (owners + serviço broker) e/ou nova instalação lê o repo.
// Health do novo endpoint (contrato mock) é o último recurso, rotulado.
export async function verifySubstitute({ cfg, http, newHealthUrl = '', expected = null }) {
  const checks = [];
  if (cfg.substituteRenderApiKey) {
    try {
      const render = new RenderClient(cfg, http);
      const owners = await render.listOwners(cfg.substituteRenderApiKey);
      const names = await render.listEnvVarNames(BROKER_REAL.serviceId, cfg.substituteRenderApiKey).catch(() => null);
      checks.push({ kind: 'render-workspace-read', ok: owners.length > 0, owners: owners.map((o) => o.id), brokerEnvReadable: Array.isArray(names) });
    } catch (err) { checks.push({ kind: 'render-workspace-read', ok: false, error: err.message }); }
  }
  if (cfg.substituteGithubToken && cfg.substituteGithubRepo) {
    try {
      const parsed = parseGitHubRepoUrl(cfg.substituteGithubRepo) || (() => { const [owner, repo] = cfg.substituteGithubRepo.split('/'); return { owner, repo }; })();
      const gh = new GitHubClient(cfg, http);
      const data = await gh.getRepo(parsed.owner, parsed.repo, cfg.substituteGithubToken);
      checks.push({ kind: 'github-repo-read', ok: Boolean(data.full_name), repo: data.full_name });
    } catch (err) { checks.push({ kind: 'github-repo-read', ok: false, error: err.message }); }
  }
  if (checks.length) return { ok: checks.every((c) => c.ok), method: 'functional', checks };
  if (newHealthUrl) {
    if (!expected) return { ok: false, method: 'mock-health-unbound', checks: [], note: 'health do novo endpoint sem vínculo esperado (consumer/version/custodian da autorização) não verifica substituto' };
    const health = await brokerHealth(cfg, http, newHealthUrl, expected);
    return { ok: health.ok, method: 'mock-health-identity-bound', checks: [{ kind: 'mock-health', ok: health.ok, url: newHealthUrl, status: health.status, identity: health.identity, consumer: expected.consumer }], health };
  }
  return { ok: false, method: 'none', checks: [], note: 'sem substituto funcional configurado (BROKER_SUBSTITUTE_RENDER_API_KEY/GITHUB) nem health do novo endpoint; health ANTIGO não conta' };
}

export async function runBroker({
  cfg, http, env, rotate = false, revoke = false, live = false, confirm = '', receiptPath,
  real = false, assisted = false, authorizationPath = '', attestationPath = '',
}) {
  assertAutomationIdentity(cfg);
  const out = { command: 'broker', mode: live ? 'live' : 'dry-run', contract: 'MOCK-UNVERIFIED', brokerReal: BROKER_REAL, steps: [] };

  if (real) {
    out.realStatus = await brokerRealStatus({ cfg, http });
    out.note = 'Adaptador real somente-leitura (Render API + GitHub quando token permite). Nenhum endpoint do broker real existe para chamar.';
    return out;
  }

  const health = await brokerHealth(cfg, http);
  out.health = health;
  out.steps.push({ step: 'health', ok: health.ok, configured: health.configured, contract: health.contract });

  if (!rotate && !revoke) {
    out.note = health.configured
      ? 'Custódia verificada via BROKER_HEALTH_URL (contrato MOCK/do custodiante; broker real sem endpoint publicado). Use --real para o adaptador somente-leitura.'
      : 'BROKER_HEALTH_URL/BROKER_ROTATE_URL ausentes: nada a verificar; custodiante precisa fornecer o endpoint. Broker real sem endpoint publicado — use --real.';
    return out;
  }

  if (rotate && revoke) {
    throw new Error('BROKER_STOP: rotate+revoke na mesma execução é proibido (VKB #4). Rotacione, verifique o substituto por consumidor, e revogue em execução separada com autorização própria.');
  }
  if (!live) {
    out.plan = [];
    if (rotate) out.plan.push({ method: 'POST', url: cfg.brokerRotateUrl || '(BROKER_ROTATE_URL ausente — passo assistido do custodiante)', body: { action: 'rotate' }, contract: 'MOCK' });
    if (revoke) out.plan.push({ method: 'POST', url: cfg.brokerRevokeUrl || '(BROKER_REVOKE_URL ausente — passo assistido do custodiante)', body: { action: 'revoke' }, contract: 'MOCK' });
    out.note = 'dry-run: nenhuma escrita executada. Live exige --confirm broker + autorização assinada + identidade provada + substituto funcional verificado antes de revogar.';
    return out;
  }
  if (confirm !== 'broker') {
    throw new Error('CONFIRMATION_REQUIRED: broker --live exige --confirm broker (confirmação digitada).');
  }

  // Gates live: identidade provada + workspace do broker lido (somente
  // leitura) + autorização assinada vinculada a workspace/identidade/
  // substituto (consumer/version/custodian).
  const { proof: identityProof } = await proveIdentity({ cfg, http });
  out.identityProof = identityProof;
  out.steps.push({ step: 'prove-identity', ok: true, appSlug: identityProof.appSlug, installationId: identityProof.installationId });
  const brokerSvc = await new RenderClient(cfg, http).getService(BROKER_REAL.serviceId).catch(() => null);
  if (!brokerSvc?.ownerId) throw new Error('RENDER_OWNER_UNKNOWN: workspace do broker não lido; live recusado (fail-closed).');
  const publicKeyPem = loadPublicKey(cfg);
  const artifacts = loadArtifacts({ path: authorizationPath || cfg.authorizationPath, dir: cfg.authorizationDir });
  const authorizations = {};
  // Substituto esperado vem da autorização; para verificar health com
  // vínculo precisamos dele antes — extraído do artefato candidato e
  // conferido pela assinatura no requireAuthorization abaixo.
  const substituteExpected = (artifacts.find((a) => a.substitute)?.substitute) || null;
  if (rotate) {
    authorizations.rotate = requireAuthorization({
      artifacts, publicKeyPem, receiptPath, action: 'broker-rotate', serviceId: BROKER_REAL.serviceId,
      workspaceId: brokerSvc.ownerId, identity: identityProof, substitute: substituteExpected,
    });
  }
  if (revoke) {
    authorizations.revoke = requireAuthorization({
      artifacts, publicKeyPem, receiptPath, action: 'broker-revoke', serviceId: BROKER_REAL.serviceId, revoke: true,
      workspaceId: brokerSvc.ownerId, identity: identityProof, substitute: substituteExpected,
    });
  }
  out.authorizations = authorizations;
  const expectedSubstitute = authorizations.rotate?.substitute || authorizations.revoke?.substitute || null;
  if (!expectedSubstitute) throw new Error('BROKER_STOP: autorização sem substitute {consumer,version,custodian}; live recusado.');

  let substitute = null;

  if (rotate) {
    let newHealthUrl = cfg.brokerNewHealthUrl || '';
    if (cfg.brokerRotateUrl && !assisted) {
      const { data } = await http.post(cfg.brokerRotateUrl, { token: cfg.brokerToken || undefined, body: { action: 'rotate' } });
      out.steps.push({ step: 'rotate', ok: true, contract: 'MOCK' });
      out.rotation = { rotated: data?.rotated ?? true };
      newHealthUrl = data?.newHealthUrl || newHealthUrl; // NUNCA fallback p/ health antigo
    } else {
      // Passo assistido do custodiante: exige atestado assinado.
      const found = findAttestation({
        attestations: loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir }),
        publicKeyPem, serviceId: BROKER_REAL.serviceId, toCredential: 'render-api-key-substitute',
      });
      if (!found.summary) throw new Error(`BROKER_STOP: rotação assistida sem atestado assinado do custodiante. ${found.errors.join('; ')}`);
      out.steps.push({ step: 'rotate-assisted', ok: true, attestation: found.summary });
      out.rotation = { rotated: true, assisted: true, attestation: found.summary };
    }
    substitute = await verifySubstitute({ cfg, http, newHealthUrl, expected: expectedSubstitute });
    out.substitute = substitute;
    out.steps.push({ step: 'verify-substitute', ok: substitute.ok, method: substitute.method });
    if (!substitute.ok) {
      out.note = 'STOP: substituto NÃO verificado. Revogação proibida; credencial antiga permanece.';
      appendReceipt(receiptPath, { command: 'broker', action: 'rotate', result: 'substitute-unverified', authorizations, identityProof, substitute, steps: out.steps }, env);
      const failure = new Error('STOP: substituto NÃO verificado (teste funcional/health do novo falhou). Revogação proibida; credencial antiga permanece.');
      failure.result = out;
      throw failure; // exit ≠ 0: nada de sucesso enganoso
    }
  }

  if (revoke) {
    if (!substitute) {
      substitute = await verifySubstitute({ cfg, http, newHealthUrl: cfg.brokerNewHealthUrl || '', expected: expectedSubstitute });
      out.substitute = substitute;
      out.steps.push({ step: 'verify-substitute', ok: substitute.ok, method: substitute.method });
    }
    // Recibo de proveniência assinado (consumer/version/custodian) +
    // prova por consumidor (substitute acima) ANTES de revogar.
    const provenance = findAttestation({
      attestations: loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir }),
      publicKeyPem, serviceId: BROKER_REAL.serviceId, toCredential: expectedSubstitute.version,
      consumer: expectedSubstitute.consumer, version: expectedSubstitute.version, custodian: expectedSubstitute.custodian,
    });
    if (!provenance.summary) {
      throw new Error(`BROKER_STOP: revogação sem recibo de proveniência assinado do substituto (consumer/version/custodian). ${provenance.errors.join('; ')}`);
    }
    out.provenance = provenance.summary;
    out.steps.push({ step: 'provenance', ok: true, ...provenance.summary });
    if (!substitute.ok) {
      throw new Error('EARLY_REVOCATION: revogação recusada sem substituto verificado por teste funcional (nova chave lê workspace / nova instalação lê repo) ou health do NOVO endpoint. Health antigo não conta.');
    }
    if (cfg.brokerRevokeUrl && !assisted) {
      await http.post(cfg.brokerRevokeUrl, { token: cfg.brokerToken || undefined, body: { action: 'revoke' } });
      out.steps.push({ step: 'revoke', ok: true, contract: 'MOCK' });
    } else {
      const found = findAttestation({
        attestations: loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir }),
        publicKeyPem, serviceId: BROKER_REAL.serviceId, toCredential: 'render-api-key-revoked',
      });
      if (!found.summary) throw new Error(`BROKER_STOP: revogação assistida sem atestado assinado do custodiante. ${found.errors.join('; ')}`);
      out.steps.push({ step: 'revoke-assisted', ok: true, attestation: found.summary });
      out.revocation = { revoked: true, assisted: true, attestation: found.summary };
    }
  }

  out.substituteVerified = Boolean(substitute?.ok);
  appendReceipt(receiptPath, {
    command: 'broker',
    action: [rotate && 'rotate', revoke && 'revoke'].filter(Boolean).join('+'),
    result: 'ok', substituteVerified: out.substituteVerified, substitute,
    authorizations, identityProof, steps: out.steps,
    authorization: authorizations.revoke || authorizations.rotate || null,
  }, env);
  return out;
}
