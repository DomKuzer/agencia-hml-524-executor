import { findAttestation, loadArtifacts, loadPublicKey, loadTrustRoot, evidenceOpts, requireAuthorization, verifyAuthorization } from './authorization.mjs';
import { assertAllowlisted, findAllowlisted, loadAlvos16 } from './alvos.mjs';
import { proveIdentity, assertExpectedOwner, validateNativeIdentity } from './identity.mjs';
import { RenderClient, normalizeRepo } from './render.mjs';
import { parseGitHubRepoUrl } from './github.mjs';
import { appendReceipt, assertExternalAnchor, readExternalAnchor } from './receipt.mjs';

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

// Piloto U2 nominal (readback VKB 7671705692; Cyber 7671830465):
// static_site — image-backed NÃO se aplica; troca é só de credencial,
// sem PATCH repo/branch, sem deploy, sem tocar os outros 15 e sem
// depender de rotação do broker.
export const PILOT = {
  serviceId: 'srv-dbudrehsrm7s73eimq2g',
  serviceName: 'kaizen-krepair-r2-hml-preview',
  workspaceId: 'tea-d8cu13jtqb8s739adr50',
  type: 'static_site',
  repoFullName: 'vkb-lab/kaizen-prisma',
  repoUrl: 'https://github.com/vkb-lab/kaizen-prisma',
  branch: 'mission/krepair-r2-media-scale-v1-hml-20261116',
  autoDeployTrigger: 'off',
  brokerServiceId: 'srv-dc40tfgu01pc73ei3sl0',
};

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
  // Convergência #1: NÃO pedir/usar JWT privado da Render GitHub App
  // oficial; baseline e selected-repos não provam inclusão nem binding.
  // Prova válida = atestado atual do painel vinculado ao serviço/repo.
  const known = (alvos?.baseline?.renderGitHubAppInstallations || []).find((i) => i.org === org);
  const jwtRefused = Boolean(cfg.renderGithubAppJwt);
  if (known && known.installationId) {
    return {
      org, repo: repoFullName, source: 'baseline-checkpoint-7663811924', installationId: known.installationId,
      repositorySelection: known.repositorySelection, includesRepo: known.repositorySelection === 'all' ? true : null,
      verified: false, status: 'baseline-known-unverified', jwtRefused,
      note: `${known.note} Baseline NÃO é qualificação viva: exige atestado atual do painel (identidade/credencial/instalação/repo ID).`,
    };
  }
  return {
    org, repo: repoFullName, source: 'baseline-checkpoint-7663811924', installationId: null,
    includesRepo: false, verified: false, status: 'blocked-not-installed', jwtRefused,
    note: known?.note || `Sem evidência de Render GitHub App instalada em ${org}; qualificação exige identidade nativa elegível provada no painel, não instalação presumida.`,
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

  const trustRoot = loadTrustRoot(cfg);
  const publicKeyPem = trustRoot?.governancePublicKey || loadPublicKey(cfg);
  const attestations = loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir });
  const strictBinding = {
    workspaceId: service.ownerId, serviceId: service.id,
    repoFullName: `${parsed.owner}/${parsed.repo}`, branch,
  };
  const found = findAttestation({ attestations, publicKeyPem, serviceId: service.id, toCredential: targetCredential, strict: strictBinding });
  const nativeIdentity = found.summary ? validateNativeIdentity(found.summary) : { ok: false, errors: ['sem atestado estrito'] };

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
  // Baseline/JWT/app própria não verificam: só campo API conferindo ou
  // atestado estrito do painel + identidade nativa válida + acesso lido.
  const verified = Boolean(
    (credentialProof.kind === 'api-field' && credentialProof.matchesTarget && found.summary && nativeIdentity.ok)
    || (found.summary && nativeIdentity.ok && newIdentityRepoAccess.ok),
  );

  const out = {
    command: 'credentials', mode: live ? 'live' : mode, serviceId: service.id, serviceName: service.name,
    current: { repo: service.repo, branch: service.branch },
    target: { repo, branch, gitCredentials: targetCredential },
    plan, identityProof, credentialProof, nativeIdentity, verified,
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
    publicKeyPem, receiptPath, trustRoot, requireTrustRoot: true, executor: cfg.executorId,
    action: 'credentials', serviceId: service.id,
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
  }, env, { ...evidenceOpts(cfg), requireExternalAnchor: true, reserveNonce: authorization.nonce });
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
    if (x.pilotU2) blockers.push('piloto static_site: image-backed não se aplica; qualificação é só do piloto (credentials qualify-pilot), sem migrar os 16 nem rotacionar broker');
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

// Qualificação REAL do piloto (convergência #1 + ordem do proprietário):
// critérios verificáveis, um a um, sem condicionar o piloto à migração
// dos 16 nem à rotação antecipada do broker — independência provada
// programaticamente pelo escopo (um serviceId, ação sem deploy/revoke,
// broker fora do escopo, outros 15 intocados).
export function qualifyPilot({ service, binding = null, bindingErrors = [], authorization = null, authorizationErrors = [], externalAnchor = null, snapshot = null } = {}) {
  const criteria = [];
  const check = (id, ok, detail) => criteria.push({ id, ok: Boolean(ok), detail });
  const svc = service || {};
  check('pilot-identity', svc.id === PILOT.serviceId && svc.name === PILOT.serviceName, `serviço ${svc.name || '?'} (${svc.id || '?'})`);
  check('workspace', svc.ownerId === PILOT.workspaceId, `workspace ${svc.ownerId || '(ausente)'} × ${PILOT.workspaceId}`);
  check('static-site', svc.type === PILOT.type, `tipo ${svc.type || '(ausente)'}; image-backed não se aplica a static_site`);
  check('source-preserved', normalizeRepo(svc.repo) === normalizeRepo(PILOT.repoUrl) && svc.branch === PILOT.branch,
    `fonte ${svc.repo || '?'}@${svc.branch || '?'} (sem PATCH repo/branch no piloto)`);
  check('autodeploy-off', svc.autoDeployTrigger === 'off', `autoDeployTrigger=${svc.autoDeployTrigger || '(ausente)'}`);
  check('not-suspended', !svc.suspended || svc.suspended === 'not_suspended', `suspended=${svc.suspended || 'not_suspended'}`);
  const native = binding ? validateNativeIdentity(binding) : { ok: false, errors: ['atestado de binding ausente'] };
  check('native-identity', native.ok && bindingErrors.length === 0,
    native.ok ? `conta ${binding.providerAccountLogin} (${binding.providerAccountType} #${binding.providerAccountId}), credencial ${binding.credentialId}, instalação ${binding.installationId}, repo #${binding.repoId}, acesso read`
      : [...native.errors, ...bindingErrors].join('; '));
  check('binding-scope', Boolean(binding
    && binding.serviceId === PILOT.serviceId && binding.workspaceId === PILOT.workspaceId
    && binding.repoFullName === PILOT.repoFullName && binding.branch === PILOT.branch),
  'atestado vinculado a serviço/workspace/repo/branch exatos do piloto');
  check('previous-binding-preserved', Boolean(binding?.previousCredentialId && binding.previousCredentialId !== binding.credentialId),
    'credencial anterior identificada e distinta (recuperação disponível)');
  check('snapshot-before-dashboard', Boolean(snapshot?.deployId && snapshot?.commitId
    && snapshot?.repo && snapshot?.branch && snapshot?.autoDeployTrigger && snapshot?.previousCredentialId),
  snapshot ? `deploy ${snapshot.deployId} commit ${snapshot.commitId}` : 'snapshot sanitizado (deploy ID/SHA/fonte/autoDeploy/credencial anterior) ausente — impede o passo Dashboard');
  check('authorization-nominal', Boolean(authorization && authorizationErrors.length === 0
    && authorization.serviceId === PILOT.serviceId && authorization.action === 'credentials'
    && authorization.deploy !== true && authorization.revoke !== true),
  authorization ? `decisão ${authorization.decisionId}, ação credentials sem deploy/revoke, executor ${authorization.executor || '(ausente)'}`
    : `autorização nominal ausente/inválida: ${authorizationErrors.join('; ') || 'não fornecida'}`);
  check('evidence-journal', Boolean(externalAnchor && externalAnchor.genesisDecisionId),
    externalAnchor ? `âncora externa count=${externalAnchor.count} genesis=${externalAnchor.genesisDecisionId}` : 'journal externo do custodiante não inicializado/verificado');
  const independence = {
    scopeServiceIds: [PILOT.serviceId],
    other15Touched: false,
    brokerServiceId: PILOT.brokerServiceId,
    brokerRotationRequired: false,
    brokerInScope: Boolean(authorization && authorization.serviceId === PILOT.brokerServiceId),
    deployRequired: false,
    patchRepoBranchRequired: false,
    proof: 'Escopo é um único serviceId (piloto) com ação credentials sem deploy/revoke; broker é outro serviceId fora do escopo e sua rotação não é precondição; os outros 15 não entram em nenhuma escrita.',
  };
  check('independence-16-broker', !independence.brokerInScope && independence.scopeServiceIds.length === 1,
    independence.proof);
  const qualified = criteria.every((c) => c.ok);
  return {
    command: 'credentials-qualify-pilot', mode: 'read-only', pilot: PILOT,
    qualified, criteria, independence,
    executionCriteria: [
      'precondições: todos os critérios acima ok (identidade nativa provada no painel, snapshot, journal externo)',
      'autorização nominal Governança vinculada ao parecer Cyber imutável/contra-assinatura, executor nominal, janela válida, nonce único reservado antes do passo Dashboard',
      'passo humano autorizado no Dashboard troca SOMENTE Git Credentials do piloto; nenhum PATCH repo/branch, nenhum deploy, nenhum custo — se o painel exigir, STOP',
      'readback independente: mesmo repo/branch/deploy ID/SHA/autoDeploy, binding novo (conta/credencial/instalação/repo ID) e vínculo anterior ainda disponível',
      'rollback: retorno assistido à credencial anterior com atestado; integral só PASS com todos os campos restaurados e evidência no journal externo',
      'fechamento sem afirmar saúde funcional nem independência global dos 16; B1 segue aberto até aceites e critérios próprios',
    ],
    humanActionsRemaining: qualified ? [
      'Governança emite autorização nominal do piloto (se ainda não emitida) após revisão VKB/Cyber deste delta',
      'autoridade humana autorizada executa o passo Dashboard e o readback; Luciana só administrativa se necessária, nunca automação',
    ] : [
      'K-gent/VKB: readback sanitizado do painel com identidade nativa elegível (conta/credencial/instalação/repo ID, seleção, acesso read, recuperação) ou decisão estrutural da Governança se Read independente for impossível',
      'custodiantes: raiz de confiança pinada + journal externo com genesis autorizado',
      'snapshot sanitizado do piloto (deploy ID/SHA atual) antes de qualquer passo Dashboard',
      'Governança: autorização nominal somente após aceites VKB/Cyber e qualificação real',
    ],
    verdict: qualified
      ? 'Piloto qualificado para autorização nominal (execução ainda depende dela; B1 não encerrado).'
      : 'Piloto NÃO qualificado ainda: critérios acima indicam exatamente o que falta; nenhuma migração dos 16 nem rotação do broker é exigida para qualificar.',
  };
}

// credentials qualify-pilot: somente leitura (Render GET + artefatos
// locais). Não escreve, não minta, não chama health/env-vars.
export async function runQualifyPilot({ cfg, http, receiptPath, authorizationPath = '', attestationPath = '', snapshotPath = '' }) {
  const render = new RenderClient(cfg, http);
  const service = await render.resolveService(PILOT.serviceId);
  const deploys = await render.listDeploys(PILOT.serviceId, 5).catch(() => []);
  const live = deploys.find((d) => d.status === 'live') || null;
  const trustRoot = loadTrustRoot(cfg);
  const publicKeyPem = trustRoot?.governancePublicKey || loadPublicKey(cfg);
  const attestations = loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir });
  const found = findAttestation({
    attestations, publicKeyPem, toCredential: undefined,
    strict: { workspaceId: PILOT.workspaceId, serviceId: PILOT.serviceId, repoFullName: PILOT.repoFullName, branch: PILOT.branch },
  });
  const binding = found.summary;
  let snapshot = null;
  if (snapshotPath) {
    const { readFileSync } = await import('node:fs');
    snapshot = JSON.parse(readFileSync(snapshotPath, 'utf8'));
  } else if (live && binding?.previousCredentialId) {
    snapshot = {
      deployId: live.id, commitId: live.commitId, repo: service.repo, branch: service.branch,
      autoDeployTrigger: service.autoDeployTrigger, previousCredentialId: binding.previousCredentialId,
    };
  }
  let authorization = null; let authorizationErrors = [];
  const artifacts = loadArtifacts({ path: authorizationPath || cfg.authorizationPath, dir: cfg.authorizationDir });
  for (const artifact of artifacts) {
    const v = verifyAuthorization(artifact, publicKeyPem, {
      action: 'credentials', serviceId: PILOT.serviceId, workspaceId: PILOT.workspaceId,
      trustRoot, executor: cfg.executorId,
    });
    if (v.ok) { authorization = { ...artifact, deploy: artifact.deploy === true, revoke: artifact.revoke === true }; authorizationErrors = []; break; }
    if (!authorizationErrors.length || v.errors.length < authorizationErrors.length) authorizationErrors = v.errors;
  }
  if (!artifacts.length) authorizationErrors = ['nenhum artefato de autorização fornecido'];
  const externalAnchor = cfg.evidenceAnchorDir && receiptPath
    ? readExternalAnchor(receiptPath, cfg.evidenceAnchorDir) : null;
  const out = qualifyPilot({
    service, binding, bindingErrors: found.summary ? [] : found.errors,
    authorization, authorizationErrors, externalAnchor, snapshot,
  });
  out.readback = {
    serviceId: service.id, name: service.name, type: service.type, ownerId: service.ownerId,
    repo: service.repo, branch: service.branch, autoDeployTrigger: service.autoDeployTrigger,
    suspended: service.suspended, gitCredentialExposedByApi: service.gitCredential,
    liveDeploy: live,
  };
  return out;
}
