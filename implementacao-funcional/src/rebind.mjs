import { RenderClient, normalizeRepo, DEPLOY_SUCCESS, DEPLOY_FAILURE } from './render.mjs';
import { parseGitHubRepoUrl } from './github.mjs';
import { assertAutomationIdentity, proveIdentity, assertExpectedOwner } from './identity.mjs';
import { appendReceipt, readReceipts, reserveIntent } from './receipt.mjs';
import { sleep } from './http.mjs';
import { assertAllowlisted, loadAlvos16 } from './alvos.mjs';
import { findAttestation, loadArtifacts, loadPublicKey, loadTrustRoot, evidenceOpts, requireAuthorization } from './authorization.mjs';
import { checkRenderAppInstallation, CREDENTIALS_LIMIT, PILOT } from './git-credentials.mjs';
import { validateNativeIdentity } from './identity.mjs';

// rebind: UM serviço por vez, somente da allowlist dos 16.
// Dry-run mostra o plano. Live exige, nesta ordem: confirmação digitada,
// allowlist (nome+id), autorização assinada Governança+Cyber em escopo,
// identidade institucional provada (GET /app+instalação+mint escopado),
// owner Render esperado, e — se a org do repo alvo difere da credencial
// atual — prova de Git Credentials (atestado assinado do passo Dashboard
// + Render app na org alvo + leitura do repo só com a nova identidade;
// campo de credencial no raw, se exposto, tem de conferir).
// PATCH repo/branch NÃO troca credencial nem deploya (docs Render).
// Poll só pelo deployId exato; commit do deploy comparado ao SHA da
// branch alvo. Divergência/erro: STOP + rollback repo/branch (+credencial
// anterior assistida com a mesma prova).

function sameGitState(svc, { repo, branch, autoDeployTrigger }) {
  const diffs = [];
  if (normalizeRepo(svc.repo) !== normalizeRepo(repo)) diffs.push(`repo: esperado ${repo}, lido ${svc.repo}`);
  if ((svc.branch || '') !== branch) diffs.push(`branch: esperado ${branch}, lido ${svc.branch}`);
  if (autoDeployTrigger != null && svc.autoDeployTrigger !== autoDeployTrigger) {
    diffs.push(`autoDeployTrigger: esperado ${autoDeployTrigger}, lido ${svc.autoDeployTrigger}`);
  }
  return diffs;
}

// Poll SOMENTE pelo deployId exato (sem fallback deploys[0]: outro deploy
// live não prova o nosso). Commit comparado ao SHA esperado, se dado.
export async function pollDeploy(render, serviceId, deployId, { timeoutMs, pollMs, steps, expectedCommit = null }) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() <= deadline) {
    let deploys;
    try {
      deploys = await render.listDeploys(serviceId, 10);
    } catch (err) {
      // Falha de leitura após efeito não prova ausência de efeito (#3).
      steps.push({ step: 'deploy', ok: false, deployId, error: err.message });
      const u = new Error(`UNCERTAIN: leitura de deploys falhou após criar deploy ${deployId} (${err.message}); efeito indeterminado — STOP sem nova mutação, reconciliar por ID/SHA`);
      u.code = 'UNCERTAIN_EFFECT'; u.deployId = deployId;
      throw u;
    }
    last = deploys.find((d) => d.id === deployId) || null;
    if (last && DEPLOY_SUCCESS.has(last.status)) {
      if (expectedCommit && last.commitId !== expectedCommit) {
        steps.push({ step: 'deploy', ok: false, deployId, status: last.status, commitId: last.commitId, expectedCommit });
        throw new Error(`Deploy ${deployId} live mas commit ${last.commitId} ≠ SHA da branch alvo ${expectedCommit}`);
      }
      steps.push({ step: 'deploy', ok: true, deployId, status: last.status, commitId: last.commitId, expectedCommit });
      return last;
    }
    if (last && DEPLOY_FAILURE.has(last.status)) {
      steps.push({ step: 'deploy', ok: false, deployId, status: last.status });
      throw new Error(`Deploy ${deployId} falhou com status ${last.status}`);
    }
    await sleep(pollMs);
  }
  steps.push({ step: 'deploy', ok: false, deployId, status: last?.status || 'deploy-id-nao-encontrado' });
  const err = new Error(`UNCERTAIN: timeout aguardando deploy ${deployId} (último status: ${last?.status || 'deployId não encontrado na lista'}); efeito incerto — STOP sem nova mutação, reconciliar por ID/SHA antes de qualquer recuperação autorizada`);
  err.code = 'UNCERTAIN_EFFECT'; err.deployId = deployId;
  throw err;
}

async function healthCheck(http, url, { attempts = 3, pollMs = 2000, steps }) {
  let lastError = null;
  for (let i = 1; i <= attempts; i++) {
    try {
      const { status } = await http.get(url, { timeoutMs: 10000 });
      if (status >= 200 && status < 400) {
        steps.push({ step: 'health', ok: true, url, status, attempt: i });
        return { ok: true, status };
      }
      lastError = new Error(`health HTTP ${status}`);
    } catch (err) { lastError = err; }
    if (i < attempts) await sleep(pollMs);
  }
  steps.push({ step: 'health', ok: false, url, error: lastError?.message });
  throw new Error(`Health check falhou em ${url}: ${lastError?.message}`);
}

// Readback com retry curto (consistência eventual) antes de declarar STOP.
async function readbackWithRetry(render, serviceId, expected, { attempts = 3, pollMs = 1000, steps, step = 'readback' }) {
  let diffs = []; let svc = null;
  for (let i = 1; i <= attempts; i++) {
    svc = await render.getService(serviceId);
    diffs = sameGitState(svc, expected);
    if (!diffs.length) {
      steps.push({ step, ok: true, attempt: i, repo: svc.repo, branch: svc.branch, autoDeployTrigger: svc.autoDeployTrigger, gitCredential: svc.gitCredential });
      return svc;
    }
    if (i < attempts) await sleep(Math.min(pollMs, 1000));
  }
  steps.push({ step, ok: false, attempts, diffs });
  throw new Error(`Divergência no readback após ${attempts} tentativas: ${diffs.join('; ')}`);
}

export async function runRebind({
  cfg, http, env, serviceRef, repo, branch,
  deploy = false, clearCache = false, health = false, healthUrl = '',
  keepAutoDeploy = false, leaveAutoDeployOff = false,
  live = false, confirm = '', confirmInteractive = null,
  receiptPath, timeoutMs = 15 * 60 * 1000, pollMs = 5000, ownerId = '',
  verifyGitHubTarget = false,
  authorizationPath = '', attestationPath = '', expectedOwnerId = '',
  toCredential = '', alvos = null,
}) {
  assertAutomationIdentity(cfg);
  if (!serviceRef) throw new Error('--service é obrigatório (id srv-* ou nome exato). Um por vez.');
  if (!repo || !/^https:\/\//.test(repo)) throw new Error('--repo deve ser URL https do repositório.');
  if (!branch) throw new Error('--branch é obrigatório.');

  const allowlist = alvos || loadAlvos16();
  const render = new RenderClient(cfg, http);
  const steps = [];
  const transitionAutoDeploy = keepAutoDeploy ? null : 'off';

  let current = null;
  let readError = null;
  try {
    current = await render.resolveService(serviceRef, ownerId);
    steps.push({ step: 'capture-previous', ok: true, serviceId: current.id, name: current.name });
  } catch (err) {
    readError = err;
    steps.push({ step: 'capture-previous', ok: false, error: err.message });
  }

  const previous = current
    ? { repo: current.repo, branch: current.branch, autoDeployTrigger: current.autoDeployTrigger }
    : null;
  const targetAutoDeploy = keepAutoDeploy
    ? (previous?.autoDeployTrigger ?? null)
    : transitionAutoDeploy;
  const target = { repo, branch, autoDeployTrigger: targetAutoDeploy };
  const effectiveHealthUrl = healthUrl || (health ? current?.url : '');
  const parsedTarget = parseGitHubRepoUrl(repo);
  const targetCredential = toCredential || parsedTarget?.owner || null;
  const allowlistEntry = current ? allowlist.services.find((s) => s.id === current.id) || null : null;

  const plan = [];
  if (current) plan.push({ method: 'GET', url: `${cfg.renderApiBase}/services/${current.id}` });
  plan.push({
    method: 'PATCH',
    url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}`,
    body: { repo, branch, autoDeployTrigger: targetAutoDeploy },
    note: 'PATCH não deploya e NÃO troca Git Credentials',
  });
  plan.push({ method: 'GET', url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}`, note: 'readback (retry curto) e comparação, incl. campo de credencial se exposto' });
  if (deploy) {
    plan.push({
      method: 'POST',
      url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}/deploys`,
      body: { clearCache: clearCache ? 'clear' : 'do_not_clear' },
      note: 'deploy explícito + poll pelo deployId exato + commit == SHA da branch alvo',
    });
  }
  if (effectiveHealthUrl) plan.push({ method: 'GET', url: effectiveHealthUrl, note: 'health check' });
  if (!keepAutoDeploy && !leaveAutoDeployOff && previous && previous.autoDeployTrigger && previous.autoDeployTrigger !== 'off') {
    plan.push({
      method: 'PATCH',
      url: `${cfg.renderApiBase}/services/${current.id}`,
      body: { repo, branch, autoDeployTrigger: previous.autoDeployTrigger },
      note: 'restaurar autoDeployTrigger anterior após verificação',
    });
  }
  plan.push({
    method: 'PATCH (rollback, só em divergência/erro)',
    url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}`,
    body: previous || { repo: '(estado anterior)', branch: '(estado anterior)', autoDeployTrigger: '(anterior)' },
    note: 'rollback restaura repo/branch; credencial anterior é passo Dashboard assistido com a mesma prova',
  });

  if (!live) {
    return {
      command: 'rebind', mode: 'dry-run', service: serviceRef,
      serviceId: current?.id || null, serviceName: current?.name || null,
      allowlisted: Boolean(allowlistEntry && allowlistEntry.name === current?.name),
      previous, target, targetCredential, deploy, healthUrl: effectiveHealthUrl || null,
      plan, steps,
      gatesLive: ['confirmação digitada', 'allowlist dos 16 (nome+id)', 'autorização assinada Governança+Cyber', 'identidade institucional provada (GET /app+instalação)', 'prova de Git Credentials se org alvo ≠ credencial atual'],
      note: readError
        ? `dry-run: nenhuma escrita executada. Leitura do estado anterior falhou (${readError.message}); plano usa placeholders onde necessário.`
        : 'dry-run: nenhuma escrita executada. Para executar: --live --confirm <nome> + autorização assinada + identidade App provada.',
    };
  }

  // ---- LIVE: gates obrigatórios, antes de qualquer escrita ----
  if (readError) throw new Error(`STOP: não foi possível ler o estado anterior (${readError.message}). Nada foi alterado.`);
  const serviceName = current.name;
  let confirmed = confirm;
  if (!confirmed && confirmInteractive) confirmed = await confirmInteractive(serviceName);
  if (confirmed !== serviceName) {
    throw new Error(`CONFIRMATION_REQUIRED: --live exige confirmação digitada do nome do serviço ("${serviceName}"). Use --confirm ${serviceName} apenas em automação aprovada.`);
  }
  const entry = assertAllowlisted(allowlist, current);
  steps.push({ step: 'allowlist', ok: true, serviceId: entry.id, pilotU2: entry.pilotU2 });
  // Owner fail-closed: workspace lido do serviço é obrigatório e, se o
  // operador declarou esperado, tem de conferir (VKB #2).
  if (!current.ownerId) throw new Error(`RENDER_OWNER_UNKNOWN: serviço ${current.id} sem ownerId; live recusado.`);
  assertExpectedOwner(cfg, current, expectedOwnerId);
  if (health && !effectiveHealthUrl) {
    throw new Error('STOP: --health pedido mas serviço não tem serviceDetails.url e nenhum --health-url foi dado.');
  }
  if (!parsedTarget) throw new Error(`STOP: live exige repo github.com (prova de identidade/credencial), recebido ${repo}`);

  const { github: gh, proof: identityProof } = await proveIdentity({ cfg, http });
  steps.push({ step: 'prove-identity', ok: true, appSlug: identityProof.appSlug, installationId: identityProof.installationId, accountLogin: identityProof.accountLogin });

  // Leitura do repo/branch alvo SOMENTE com token da nova instalação:
  // prova de acesso + SHA esperado (vinculado na autorização).
  const repoData = await gh.getRepo(parsedTarget.owner, parsedTarget.repo);
  const branchData = await gh.getBranch(parsedTarget.owner, parsedTarget.repo, branch);
  const expectedCommit = branchData?.commit?.sha || null;
  steps.push({ step: 'verify-github-target', ok: true, repo: `${parsedTarget.owner}/${parsedTarget.repo}`, private: Boolean(repoData.private), branch, sha: expectedCommit, via: identityProof.tokenSource });
  if (!expectedCommit) throw new Error('STOP: SHA da branch alvo é obrigatório (vínculo da autorização + deploy fixado); GitHub não retornou.');

  // Autorização independente vinculada a workspace+serviço+identidade+
  // escopo+SHA+validade, consumo único (nonce). --confirm do executor
  // é só reconhecimento digitado; nunca substitui esta autorização.
  const trustRoot = loadTrustRoot(cfg);
  const publicKeyPem = trustRoot?.governancePublicKey || loadPublicKey(cfg);
  const authorization = requireAuthorization({
    artifacts: loadArtifacts({ path: authorizationPath || cfg.authorizationPath, dir: cfg.authorizationDir }),
    publicKeyPem, receiptPath, trustRoot, requireTrustRoot: true, executor: cfg.executorId,
    action: 'rebind', serviceId: current.id,
    workspaceId: current.ownerId, identity: identityProof, sha: expectedCommit,
    from: { repo: previous.repo, branch: previous.branch },
    to: { repo, branch, gitCredentials: targetCredential, sha: expectedCommit },
    deploy,
  });
  steps.push({ step: 'authorization', ok: true, decisionId: authorization.decisionId, approvers: authorization.approvers, workspaceId: authorization.workspaceId });

  // Gate Git Credentials: org alvo ≠ credencial atual (baseline ou campo
  // exposto) exige atestado assinado + Render app na org + acesso provado
  // acima. Sem prova, não declara conclusão: STOP antes do PATCH.
  const priorReceipts = receiptPath ? readReceipts(receiptPath) : [];
  const lastOk = [...priorReceipts].reverse().find((r) => r.serviceId === current.id && r.result === 'ok' && r.credentialProof?.targetCredential);
  const currentCredential = current.gitCredential?.exposed ? current.gitCredential.value
    : (lastOk?.credentialProof.targetCredential || entry.gitCredentialsAtual);
  const targetCredentialId = authorization.to?.credentialId || null;
  const currentCredentialId = current.gitCredential?.exposed ? current.gitCredential.value
    : (lastOk?.credentialProof?.attestation?.credentialId || null);
  // Nome de org igual NÃO dispensa prova (#1): troca é por credentialId.
  const credentialSwapRequired = targetCredential !== currentCredential
    || Boolean(targetCredentialId && currentCredentialId && targetCredentialId !== currentCredentialId);
  let credentialProof = { required: credentialSwapRequired, currentCredential, targetCredential, kind: 'not-required' };
  const attestations = loadArtifacts({ path: attestationPath || cfg.attestationPath, dir: cfg.attestationDir });
  if (credentialSwapRequired) {
    const renderAppCheck = await checkRenderAppInstallation({
      cfg, http, alvos: allowlist, org: targetCredential, repoFullName: `${parsedTarget.owner}/${parsedTarget.repo}`,
    });
    const found = findAttestation({
      attestations, publicKeyPem, serviceId: current.id, toCredential: targetCredential,
      strict: { workspaceId: current.ownerId, serviceId: current.id, repoFullName: `${parsedTarget.owner}/${parsedTarget.repo}`, branch },
    });
    const nativeIdentity = found.summary ? validateNativeIdentity(found.summary, { allowLogin: targetCredential === entry.gitCredentialsAtual ? targetCredential : null }) : { ok: false, errors: ['sem atestado estrito'] };
    const exposedContradicts = current.gitCredential?.exposed && current.gitCredential.value !== targetCredential;
    credentialProof = {
      required: true, currentCredential, targetCredential,
      kind: current.gitCredential?.exposed ? 'api-field' : 'indirect',
      apiField: current.gitCredential, renderAppCheck,
      attestation: found.summary || null, nativeIdentity,
      newIdentityRepoAccess: true, limit: CREDENTIALS_LIMIT,
    };
    if (exposedContradicts) {
      throw new Error(`CREDENTIALS_STOP: API expõe credencial atual "${current.gitCredential.value}" ≠ alvo "${targetCredential}"; PATCH não troca credencial. Execute o passo Dashboard e ateste. Nada foi alterado.`);
    }
    if (!found.summary || !nativeIdentity.ok) {
      throw new Error(`CREDENTIALS_STOP: troca de Git Credentials (${currentCredential} -> ${targetCredential}) sem atestado ESTRITO do painel/identidade nativa válida. ${(found.errors || []).join('; ')} ${nativeIdentity.errors.join('; ')}. Baseline/JWT/app própria não provam binding. Nada foi alterado. ${CREDENTIALS_LIMIT}`);
    }
    steps.push({ step: 'git-credentials-proof', ok: true, from: currentCredential, to: targetCredential, attestation: found.summary, renderApp: renderAppCheck.status });
  }

  const alreadyTarget = sameGitState(current, { repo, branch, autoDeployTrigger: null }).length === 0;
  let patched = false;
  let deployWentLive = false;
  let uncertain = null;
  // SHA atualmente live (para rollback fixado, nunca branch latest).
  const priorDeploys = await render.listDeploys(current.id, 10).catch(() => []);
  const previousDeploy = priorDeploys.find((d) => d.status === 'live') || null;
  const previousCommit = previousDeploy?.commitId || null;
  const previousDeployId = previousDeploy?.id || null;
  steps.push({ step: 'capture-previous-commit', ok: Boolean(previousCommit && previousDeployId), previousCommit, previousDeployId });
  // Snapshot obrigatório ANTES de qualquer mutação que possa afetar
  // deploy (#3): sem SHA/deploy ID anterior, nenhuma escrita.
  if (!previousCommit || !previousDeployId) {
    throw new Error('STOP: snapshot anterior incompleto (deploy ID/SHA live ausentes); ação mutante recusada antes de qualquer escrita.');
  }

  const rollback = async (reason) => {
    steps.push({ step: 'STOP', ok: false, reason });
    if (uncertain) {
      // Efeito incerto: NENHUMA nova mutação (nem rollback). Recuperação
      // só após reconciliação por ID/SHA + nova autorização.
      steps.push({ step: 'rollback', ok: false, uncertain: true, note: 'STOP sem nova mutação; reconciliar (comando reconcile) e pedir autorização de recuperação' });
      return { rolledBack: false, verified: false, uncertain: true, credentialRollback: { required: credentialSwapRequired, verified: false, assisted: credentialSwapRequired } };
    }
    // Credencial anterior: passo Dashboard assistido, mesma prova
    // (atestado de retorno). Sem ele, rollback de credencial NÃO verificado.
    let credentialRollback = { required: credentialSwapRequired, verified: !credentialSwapRequired, assisted: credentialSwapRequired };
    if (credentialSwapRequired) {
      const back = findAttestation({ attestations, publicKeyPem, serviceId: current.id, toCredential: currentCredential });
      credentialRollback = {
        required: true, assisted: true, from: targetCredential, to: currentCredential,
        verified: Boolean(back.summary), attestation: back.summary || null,
        note: back.summary ? 'atestado de retorno presente' : 'exige passo Dashboard de retorno + atestado assinado; não declarado verificado',
      };
    }
    if (!patched) {
      const verified = credentialRollback.verified;
      steps.push({ step: 'rollback', ok: verified, note: 'nada havia sido alterado na fonte' });
      return { rolledBack: true, verified, credentialRollback };
    }
    try {
      patched = true; // já estava; manter antes do PATCH de retorno
      await render.patchServiceGit(current.id, previous);
      const backSvc = await readbackWithRetry(render, current.id, previous, { pollMs, steps, step: 'rollback-readback' });
      if (backSvc.gitCredential?.exposed && backSvc.gitCredential.value !== currentCredential) {
        credentialRollback.verified = false;
        credentialRollback.note = `campo de credencial exposto ainda é "${backSvc.gitCredential.value}" ≠ anterior "${currentCredential}"`;
      }
      steps.push({ step: 'rollback', ok: true, restored: previous, credentialRollback });
      if (deployWentLive) {
        // Deploy de recuperação exige autorização específica (#3): sem
        // recovery.deploy no artefato, nenhum deploy implícito.
        if (authorization.recovery?.deploy !== true) {
          steps.push({ step: 'rollback-deploy', ok: false, note: 'sem autorização específica de recuperação; deploy de rollback NÃO criado' });
          return { rolledBack: true, verified: false, credentialRollback, recoveryDeployAuthorized: false };
        }
        const dep = await render.createDeploy(current.id, { clearCache: 'do_not_clear', commitId: previousCommit });
        await pollDeploy(render, current.id, dep.id, { timeoutMs, pollMs, steps, expectedCommit: previousCommit });
        steps.push({ step: 'rollback-deploy', ok: true, deployId: dep.id, commitId: previousCommit });
      }
      // Integral só PASS com credencial também verificada (#3).
      return { rolledBack: true, verified: credentialRollback.verified, credentialRollback };
    } catch (err) {
      steps.push({ step: 'rollback', ok: false, error: err.message, credentialRollback });
      return { rolledBack: false, verified: false, error: err.message, credentialRollback };
    }
  };

  // Estado anterior DURÁVEL antes da primeira escrita (recibo intent
  // com fsync+âncora; consome o nonce — uso único mesmo se cair aqui).
  reserveIntent(receiptPath, {
    command: 'rebind', result: 'intent', serviceId: current.id, serviceName,
    previous, previousCommit, previousDeployId, target, expectedCommit, authorization, identityProof, credentialProof,
    snapshot: { ...previous, previousCommit, previousDeployId, credentialId: currentCredentialId },
  }, env, { ...evidenceOpts(cfg), reserveNonce: authorization.nonce });
  steps.push({ step: 'intent-recorded', ok: true, previousCommit });

  try {
    if (alreadyTarget && !deploy) {
      steps.push({ step: 'patch', ok: true, note: 'serviço já está no repo/branch alvo; nenhum PATCH necessário' });
    } else if (!alreadyTarget) {
      patched = true; // ANTES do PATCH: erro de rede pode ter aplicado
      try {
        await render.patchServiceGit(current.id, target);
        steps.push({ step: 'patch', ok: true, target });
      } catch (err) {
        const reconciled = await render.getService(current.id).catch(() => null);
        if (reconciled && sameGitState(reconciled, target).length === 0) {
          steps.push({ step: 'patch', ok: true, reconciled: true, note: `PATCH retornou erro (${err.message}) mas GET confirma alvo aplicado` });
        } else if (reconciled && sameGitState(reconciled, previous).length === 0) {
          patched = false; // GET prova: nada aplicado; erro é certo, sem rollback
          throw err;
        } else {
          uncertain = `PATCH com erro (${err.message}) e GET indeterminado (${reconciled ? `${reconciled.repo}@${reconciled.branch}` : 'leitura falhou'})`;
          const u = new Error(`UNCERTAIN: ${uncertain}; STOP sem nova mutação, reconciliar por ID/SHA`);
          u.code = 'UNCERTAIN_EFFECT';
          throw u;
        }
      }
      const readback = await readbackWithRetry(render, current.id, target, { pollMs, steps });
      if (readback.gitCredential?.exposed && readback.gitCredential.value !== targetCredential) {
        throw new Error(`Readback: campo de credencial "${readback.gitCredential.value}" ≠ alvo "${targetCredential}" (PATCH não troca credencial)`);
      }
    }

    let deployResult = null;
    if (deploy) {
      let dep;
      try {
        dep = await render.createDeploy(current.id, { clearCache: clearCache ? 'clear' : 'do_not_clear', commitId: expectedCommit });
      } catch (err) {
        // 4xx = recusa definitiva do Render (deploy NÃO criado): erro
        // certo, rollback permitido. 5xx/rede/timeout = incerto.
        if (err.status && err.status >= 400 && err.status < 500) throw err;
        uncertain = `POST deploy com erro (${err.message}); deploy pode ter sido criado`;
        const u = new Error(`UNCERTAIN: ${uncertain}; STOP sem nova mutação, reconciliar deploys por ID/SHA`);
        u.code = 'UNCERTAIN_EFFECT';
        throw u;
      }
      steps.push({ step: 'deploy-created', ok: true, deployId: dep.id, status: dep.status });
      deployResult = await pollDeploy(render, current.id, dep.id, { timeoutMs, pollMs, steps, expectedCommit });
      deployWentLive = true;
      if (credentialSwapRequired) {
        credentialProof.deployExactCommit = { deployId: deployResult.id, commitId: deployResult.commitId, expectedCommit, match: true };
      }
    }

    if (effectiveHealthUrl) {
      await healthCheck(http, effectiveHealthUrl, { pollMs: Math.min(pollMs, 2000), steps });
    }

    if (patched && !keepAutoDeploy && !leaveAutoDeployOff
        && previous.autoDeployTrigger && previous.autoDeployTrigger !== 'off') {
      const restored = { repo, branch, autoDeployTrigger: previous.autoDeployTrigger };
      try {
        await render.patchServiceGit(current.id, restored);
      } catch (err) {
        const reconciled = await render.getService(current.id).catch(() => null);
        if (!reconciled || sameGitState(reconciled, restored).length !== 0) {
          uncertain = `restauração de autoDeploy com erro (${err.message}) e estado indeterminado`;
          const u = new Error(`UNCERTAIN: ${uncertain}; STOP sem nova mutação, reconciliar por ID/SHA`);
          u.code = 'UNCERTAIN_EFFECT';
          throw u;
        }
        steps.push({ step: 'restore-autodeploy', ok: true, reconciled: true });
      }
      await readbackWithRetry(render, current.id, restored, { pollMs, steps, step: 'restore-autodeploy-readback' });
      steps.push({ step: 'restore-autodeploy', ok: true, autoDeployTrigger: previous.autoDeployTrigger });
    }

    const receipt = appendReceipt(receiptPath, {
      command: 'rebind', result: 'ok', serviceId: current.id, serviceName,
      previous, target, authorization, identityProof, credentialProof,
      deploy: deployResult ? { id: deployResult.id, status: deployResult.status, commitId: deployResult.commitId, expectedCommit } : null,
      healthUrl: effectiveHealthUrl || null, steps,
    }, env, { ...evidenceOpts(cfg), requireExternalAnchor: true });
    return {
      command: 'rebind', mode: 'live', result: 'ok',
      serviceId: current.id, serviceName, previous, target,
      authorization, identityProof, credentialProof,
      deploy: deployResult, steps, receiptHash: receipt.hash,
    };
  } catch (err) {
    if (err.code === 'UNCERTAIN_EFFECT' && !uncertain) uncertain = err.message;
    const rb = await rollback(err.message);
    const receipt = appendReceipt(receiptPath, {
      command: 'rebind', result: rb.uncertain ? 'uncertain' : rb.verified ? 'rolled-back' : 'rollback-unverified',
      serviceId: current.id, serviceName, previous, target,
      authorization, identityProof, credentialProof,
      error: err.message, rollback: rb, steps,
    }, env, { ...evidenceOpts(cfg), requireExternalAnchor: true });
    const failure = new Error(`STOP: ${err.message} | ${rb.uncertain ? 'efeito INCERTO, nenhuma nova mutação feita — reconciliar e pedir autorização de recuperação' : `rollback ${rb.verified ? 'verificado (estado anterior restaurado)' : 'NÃO verificado — intervenção humana necessária'}`}${rb.credentialRollback?.required && !rb.credentialRollback.verified ? ' | credencial anterior NÃO verificada (passo Dashboard assistido pendente)' : ''}`);
    failure.result = {
      command: 'rebind', mode: 'live', result: rb.uncertain ? 'uncertain' : rb.verified ? 'rolled-back' : 'rollback-unverified',
      serviceId: current.id, serviceName, previous, target, error: err.message,
      rollback: rb, steps, receiptHash: receipt.hash,
    };
    throw failure;
  }
}

// reconcile: SOMENTE leitura. Compara intent mais recente do recibo com
// estado atual do serviço e deploys (ID/SHA) para decidir recuperação
// autorizada após efeito incerto. Não muta nada.
export async function reconcileRebind({ cfg, http, serviceRef, receiptPath }) {
  const render = new RenderClient(cfg, http);
  const service = await render.resolveService(serviceRef);
  const deploys = await render.listDeploys(service.id, 10);
  const receipts = receiptPath ? readReceipts(receiptPath) : [];
  const intent = [...receipts].reverse().find((r) => r.command === 'rebind' && r.serviceId === service.id && r.result === 'intent') || null;
  const last = [...receipts].reverse().find((r) => r.command === 'rebind' && r.serviceId === service.id) || null;
  const atTarget = intent ? sameGitState(service, intent.target).length === 0 : null;
  const atPrevious = intent ? sameGitState(service, intent.previous).length === 0 : null;
  return {
    command: 'reconcile', mode: 'read-only', serviceId: service.id, serviceName: service.name,
    ownerId: service.ownerId, current: { repo: service.repo, branch: service.branch, autoDeployTrigger: service.autoDeployTrigger, gitCredential: service.gitCredential },
    deploys, intent: intent ? { previous: intent.previous, previousCommit: intent.previousCommit, target: intent.target, expectedCommit: intent.expectedCommit, decisionId: intent.authorization?.decisionId } : null,
    lastResult: last?.result || null, atTarget, atPrevious,
    verdict: !intent ? 'sem intent registrado' : atTarget ? 'estado = alvo do intent' : atPrevious ? 'estado = anterior ao intent' : 'estado diverge de alvo e anterior — intervenção humana',
    note: 'Somente leitura. Recuperação exige nova autorização nominal Governança+Cyber.',
  };
}
