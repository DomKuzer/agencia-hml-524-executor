import { findAttestation, loadArtifacts, loadPublicKey, requireAuthorization } from './authorization.mjs';
import { assertAllowlisted, findAllowlisted, loadAlvos16 } from './alvos.mjs';
import { proveIdentity, assertExpectedOwner } from './identity.mjs';
import { RenderClient } from './render.mjs';
import { parseGitHubRepoUrl } from './github.mjs';
import { appendReceipt } from './receipt.mjs';

// Git Deployment Credentials — verdade documentada (Render docs oficiais:
// render.com/docs/git-provider, /docs/login-settings,
// api-docs.render.com/reference/update-service):
// - PATCH /v1/services/{id} repo/branch NÃO troca Git Credentials (sem
//   campo de credencial) e não deploya sozinho.
// - NENHUM endpoint API documentado troca Git Deployment Credentials.
// - Troca real é Dashboard: novo titular conecta conta Git em Account
//   Settings > Account Security > Git Deployment Credentials > Add
//   credential; Render GitHub App instalada na org com o repo em
//   Repository access; nova credencial com acesso ao repo ANTES; depois
//   Settings do serviço > atualizar Git credentials.
// - Edit Source (Build > Source > Edit) troca repo/imagem e deploya;
//   não troca credencial.
// Logo: esta ferramenta modela a troca como plano assistido verificável
// (precondições checadas programaticamente + passo Dashboard registrado
// como ação humana assinada) e NUNCA declara conclusão sem prova.

export const CREDENTIALS_LIMIT = 'Sem endpoint API documentado para trocar Git Deployment Credentials (fontes: render.com/docs/git-provider, render.com/docs/login-settings, api-docs.render.com/reference/update-service). Troca é passo humano no Dashboard; PATCH repo/branch não troca credencial.';

export function credentialState({ entry, service, toCredential }) {
  return {
    serviceId: service?.id || entry?.id || null,
    serviceName: service?.name || entry?.name || null,
    currentCredentialBaseline: entry?.gitCredentialsAtual || null,
    currentCredentialExposedByApi: service?.gitCredential?.exposed ? service.gitCredential : { exposed: false, value: null, field: null },
    targetCredential: toCredential || null,
    swapRequired: Boolean(toCredential && entry && toCredential !== entry.gitCredentialsAtual),
  };
}

// Precondição: Render GitHub App instalada na org alvo incluindo o repo.
// Baseline conhecida (alvos-16): vkb-lab instalação 136626272 all repos;
// kaizen-OS sem Render app. Via GitHub API só quando o token permite
// (JWT do próprio Render app em RENDER_GITHUB_APP_JWT — raro); sem isso,
// estado honesto é o da baseline/evidência fornecida, nunca inventado.
export async function checkRenderAppInstallation({ cfg, http, alvos, org, repoFullName }) {
  const known = (alvos?.baseline?.renderGitHubAppInstallations || []).find((i) => i.org === org);
  if (cfg.renderGithubAppJwt) {
    try {
      const { data } = await http.get(`${cfg.githubApiBase}/orgs/${encodeURIComponent(org)}/installation`, { token: cfg.renderGithubAppJwt });
      const selection = data.repository_selection || null;
      return {
        org, repo: repoFullName, source: 'github-api', installationId: data.id ?? null,
        repositorySelection: selection,
        includesRepo: selection === 'all' ? true : null,
        status: selection === 'all' ? 'verified' : 'unverified-selection',
        note: selection === 'all' ? 'Render app instalada com All repositories.' : 'Instalação existe; inclusão do repo precisa conferência em Repository access.',
      };
    } catch (err) {
      return { org, repo: repoFullName, source: 'github-api', installationId: null, includesRepo: false, status: 'not-found', note: `GitHub API não confirmou instalação do Render app em ${org}: ${err.message}` };
    }
  }
  if (known && known.installationId) {
    return { org, repo: repoFullName, source: 'baseline-checkpoint-7663811924', installationId: known.installationId, repositorySelection: known.repositorySelection, includesRepo: known.repositorySelection === 'all', status: 'baseline-known', note: known.note };
  }
  return {
    org, repo: repoFullName, source: 'baseline-checkpoint-7663811924', installationId: null,
    includesRepo: false, status: 'blocked-not-installed',
    note: known?.note || `Sem evidência de Render GitHub App instalada em ${org}; instalar e incluir ${repoFullName} em Repository access antes da troca.`,
  };
}

export function buildCredentialsPlan({ entry, service, targetRepo, targetBranch, toCredential, renderAppCheck, newIdentityRepoAccess, attestationSummary }) {
  const state = credentialState({ entry, service, toCredential });
  const steps = [
    {
      step: 1, action: 'Novo titular conecta conta Git: Dashboard > Account Settings > Account Security > Git Deployment Credentials > Add credential',
      kind: 'human-dashboard', status: attestationSummary ? 'attested' : 'pending-human',
    },
    {
      step: 2, action: `Render GitHub App instalada na org ${toCredential} com ${targetRepo} em Repository access`,
      kind: 'precondition-checked', status: renderAppCheck?.includesRepo ? 'ok' : 'blocked',
      evidence: renderAppCheck || null,
    },
    {
      step: 3, action: `Nova credencial/identidade com acesso de leitura ao repo alvo ${targetRepo} ANTES da troca`,
      kind: 'precondition-checked', status: newIdentityRepoAccess?.ok ? 'ok' : 'unverified',
      evidence: newIdentityRepoAccess || null,
    },
    {
      step: 4, action: 'Dashboard > Settings do serviço > atualizar Git credentials para a nova credencial',
      kind: 'human-dashboard', status: attestationSummary ? 'attested' : 'pending-human',
      attestation: attestationSummary || null,
    },
    {
      step: 5, action: `PATCH repo/branch (${targetRepo}@${targetBranch}) via API — não troca credencial, não deploya`,
      kind: 'api', status: 'planned',
    },
    {
      step: 6, action: 'Prova: campo de credencial no raw se API expuser; senão prova indireta forte (deploy do commit exato da branch alvo + leitura do repo privado só com token da nova instalação + atestado assinado do passo Dashboard)',
      kind: 'verification', status: 'planned',
    },
  ];
  const blocked = steps.filter((s) => s.status === 'blocked');
  return { state, steps, blocked: blocked.map((s) => s.step), limit: CREDENTIALS_LIMIT };
}

// credentials plan|verify (dry-run/leitura) e registro live do atestado
// (credentials --live: grava recibo, nenhuma escrita no Render — a troca
// em si é Dashboard). Live exige autorização action=credentials.
export async function runCredentials({
  cfg, http, env, mode = 'plan', serviceRef, repo, branch = 'main', toCredential,
  live = false, confirm = '', receiptPath, authorizationPath = '', attestationPath = '',
  alvos = null,
}) {
  if (!serviceRef) throw new Error('--service é obrigatório.');
  if (!repo) throw new Error('--repo é obrigatório (URL https do repo alvo).');
  const parsed = parseGitHubRepoUrl(repo);
  if (!parsed) throw new Error(`--repo deve ser github.com, recebido ${repo}`);
  const targetCredential = toCredential || parsed.owner;
  const allowlist = alvos || loadAlvos16();
  const entry0 = findAllowlisted(allowlist, serviceRef);
  if (!entry0) throw new Error(`ALLOWLIST_STOP: ${serviceRef} não está na allowlist dos 16.`);
  const render = new RenderClient(cfg, http);
  const service = await render.resolveService(entry0.id);
  const entry = assertAllowlisted(allowlist, service);
  assertExpectedOwner(cfg, service);

  const renderAppCheck = await checkRenderAppInstallation({
    cfg, http, alvos: allowlist, org: targetCredential, repoFullName: `${parsed.owner}/${parsed.repo}`,
  });

  // Acesso da nova identidade ao repo: prova via identidade institucional
  // (quando há App) lendo repo+branch; sem App, unverified honesto.
  let identityProof = null; let newIdentityRepoAccess = { ok: false, note: 'sem GitHub App configurado para provar leitura do repo alvo' };
  let branchSha = null; let repoPrivate = null;
  try {
    const proven = await proveIdentity({ cfg, http });
    identityProof = proven.proof;
    const repoData = await proven.github.getRepo(parsed.owner, parsed.repo);
    repoPrivate = Boolean(repoData.private);
    const branchData = await proven.github.getBranch(parsed.owner, parsed.repo, branch);
    branchSha = branchData?.commit?.sha || null;
    newIdentityRepoAccess = { ok: true, repo: `${parsed.owner}/${parsed.repo}`, private: repoPrivate, branch, branchSha, via: identityProof.tokenSource, accountLogin: identityProof.accountLogin };
  } catch (err) {
    newIdentityRepoAccess = { ok: false, note: err.message };
  }

  const publicKeyPem = loadPublicKey(cfg);
  const attestations = loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir });
  const found = findAttestation({ attestations, publicKeyPem, serviceId: service.id, toCredential: targetCredential });

  const plan = buildCredentialsPlan({
    entry, service, targetRepo: `${parsed.owner}/${parsed.repo}`, targetBranch: branch,
    toCredential: targetCredential, renderAppCheck, newIdentityRepoAccess,
    attestationSummary: found.summary || null,
  });

  const exposed = service.gitCredential;
  const credentialProof = exposed?.exposed
    ? { kind: 'api-field', field: exposed.field, value: exposed.value, matchesTarget: exposed.value === targetCredential }
    : {
      kind: 'indirect', apiFieldExposed: false,
      attestation: found.summary || null,
      newIdentityRepoAccess: newIdentityRepoAccess.ok,
      deployExactCommit: 'pendente: só o rebind com --deploy prova (commit exato da branch alvo)',
    };
  const verified = Boolean(
    (credentialProof.kind === 'api-field' && credentialProof.matchesTarget)
    || (found.summary && newIdentityRepoAccess.ok && renderAppCheck.includesRepo),
  );

  const out = {
    command: 'credentials', mode: live ? 'live' : mode, serviceId: service.id, serviceName: service.name,
    current: { repo: service.repo, branch: service.branch },
    target: { repo, branch, gitCredentials: targetCredential },
    plan, identityProof, credentialProof, verified,
    note: verified
      ? 'Precondições + atestado conferem (prova de deploy do commit exato continua sendo do rebind).'
      : 'NÃO verificado: não declarar troca de credencial concluída. Ver steps bloqueados/pendentes.',
  };

  if (!live) return out;

  // Live aqui = registrar o passo assistido no recibo (sem escrita Render).
  if (confirm !== service.name) throw new Error(`CONFIRMATION_REQUIRED: credentials --live exige --confirm ${service.name}.`);
  if (!identityProof) throw new Error('IDENTITY_NOT_PROVEN: credentials --live exige identidade institucional provada.');
  if (!service.ownerId) throw new Error('RENDER_OWNER_UNKNOWN: workspace do serviço não lido; live recusado.');
  if (!branchSha) throw new Error('STOP: SHA da branch alvo obrigatório para vínculo da autorização.');
  const authorization = requireAuthorization({
    artifacts: loadArtifacts({ path: authorizationPath || cfg.authorizationPath, dir: cfg.authorizationDir }),
    publicKeyPem, receiptPath, action: 'credentials', serviceId: service.id,
    workspaceId: service.ownerId, identity: identityProof, sha: branchSha,
    from: { repo: service.repo, branch: service.branch, gitCredentials: entry.gitCredentialsAtual },
    to: { repo, branch, gitCredentials: targetCredential, sha: branchSha },
  });
  if (!verified) {
    throw new Error(`CREDENTIALS_STOP: registro live recusado sem prova (atestado assinado + acesso da nova identidade + Render app na org). ${found.errors?.join('; ') || ''}`);
  }
  const receipt = appendReceipt(receiptPath, {
    command: 'credentials', result: 'assisted-step-recorded', serviceId: service.id, serviceName: service.name,
    authorization, identityProof, credentialProof, attestation: found.summary,
    note: 'Troca de Git Credentials é passo humano no Dashboard (sem endpoint API); este recibo registra atestado+provas, nenhuma escrita Render feita.',
  }, env);
  out.receiptHash = receipt.hash;
  out.authorization = authorization;
  return out;
}

// Qualificação dos 16 (VKB #1): matriz executável repos/branches/
// serviços × credencial atual × Render GitHub App por org, com motivo
// de bloqueio por serviço. Somente leitura sobre a baseline; não
// declara qualificado o que a baseline não prova.
export function qualify16(alvos) {
  const services = alvos.services;
  const repos = [...new Set(services.map((x) => x.originRepo))];
  const branchesKnown = [...new Set(services.map((x) => x.originBranch).filter(Boolean))];
  const orgs = [...new Set(repos.map((r) => r.split('/')[0]))];
  const installations = alvos.baseline?.renderGitHubAppInstallations || [];
  const rows = services.map((x) => {
    const targetOrg = 'kaizen-OS';
    const inst = installations.find((i) => i.org === targetOrg);
    const blockers = [];
    if (!inst?.installationId) blockers.push(`Render GitHub App ausente em ${targetOrg} (baseline)`);
    if (!x.originBranch) blockers.push('branch de origem ausente na fonte (não inventar)');
    blockers.push('troca de Git Credentials é passo Dashboard assistido com atestado (sem API)');
    return {
      name: x.name, id: x.id, originRepo: x.originRepo, originBranch: x.originBranch,
      gitCredentialsAtual: x.gitCredentialsAtual, pilotU2: Boolean(x.pilotU2),
      qualified: false, blockers,
    };
  });
  return {
    command: 'credentials-qualify', mode: 'read-only-baseline',
    totals: {
      services: services.length, repos: repos.length, reposList: repos,
      branchesKnown: branchesKnown.length, branchesKnownList: branchesKnown,
      branchesUnknown: services.filter((x) => !x.originBranch).length,
      orgs, rebindDone: 0,
    },
    renderGitHubApp: installations,
    rows,
    mechanism: {
      supported: 'Dashboard: novo titular adiciona Git Deployment Credential (Account Settings > Account Security) + Render GitHub App instalada na org alvo com repo em Repository access + Settings do serviço atualiza Git credentials, com nova credencial já tendo acesso ao repo (render.com/docs/git-provider).',
      api: CREDENTIALS_LIMIT,
      editSource: 'Edit Source troca repo/imagem e deploya; NÃO troca Git Credentials — proibido como substituto.',
      alternativeImageBacked: {
        what: 'Converter serviço para image-backed (prebuilt Docker image de registry privado, ex. GHCR da org independente) elimina Git Credentials do Render: build fora do Render, deploy por imageUrl/digest via API.',
        impact: 'Perde auto-deploy por push e build previews Git; exige pipeline de build+registry credential (workspace) e mudança de fonte do serviço (Dashboard/API) por serviço; disco/env preserváveis na conversão assistida.',
        cost: 'Registry GHCR dentro do plano GitHub existente = sem custo novo esperado (confirmar limites); tempo de pipeline por repo.',
        recovery: 'Rollback por digest anterior via API (imageUrl) ou retorno a Git-backed com credencial; manter imagem anterior publicada.',
        when: 'Só se o mecanismo Dashboard for inviável para a identidade institucional; decisão Governança+Cyber, não executada aqui.',
      },
    },
    verdict: '0/16 qualificados para troca hoje: falta Render GitHub App em kaizen-OS + atestados + autorização nominal do piloto. Mecanismo suportado identificado; nenhuma instalação/execução feita.',
  };
}
