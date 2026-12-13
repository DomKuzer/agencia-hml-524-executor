import { RenderClient, normalizeRepo, DEPLOY_SUCCESS, DEPLOY_FAILURE } from './render.mjs';
import { GitHubClient, parseGitHubRepoUrl } from './github.mjs';
import { assertAutomationIdentity } from './identity.mjs';
import { appendReceipt } from './receipt.mjs';
import { sleep } from './http.mjs';

// rebind: UM serviço por vez. Captura estado anterior -> PATCH repo/branch
// (autoDeployTrigger off durante a transição, salvo --keep-autodeploy) ->
// readback e compara -> deploy só com --deploy explícito -> health opcional.
// Qualquer divergência/erro: STOP + rollback (PATCH de volta + readback).
// PATCH no Render NÃO deploya; deploy é chamada separada.

function sameGitState(svc, { repo, branch, autoDeployTrigger }) {
  const diffs = [];
  if (normalizeRepo(svc.repo) !== normalizeRepo(repo)) diffs.push(`repo: esperado ${repo}, lido ${svc.repo}`);
  if ((svc.branch || '') !== branch) diffs.push(`branch: esperado ${branch}, lido ${svc.branch}`);
  if (autoDeployTrigger != null && svc.autoDeployTrigger !== autoDeployTrigger) {
    diffs.push(`autoDeployTrigger: esperado ${autoDeployTrigger}, lido ${svc.autoDeployTrigger}`);
  }
  return diffs;
}

async function pollDeploy(render, serviceId, deployId, { timeoutMs, pollMs, steps }) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() <= deadline) {
    const deploys = await render.listDeploys(serviceId, 10);
    last = deploys.find((d) => d.id === deployId) || deploys[0] || null;
    if (last && DEPLOY_SUCCESS.has(last.status)) {
      steps.push({ step: 'deploy', ok: true, deployId, status: last.status, commitId: last.commitId });
      return last;
    }
    if (last && DEPLOY_FAILURE.has(last.status)) {
      steps.push({ step: 'deploy', ok: false, deployId, status: last.status });
      throw new Error(`Deploy ${deployId} falhou com status ${last.status}`);
    }
    await sleep(pollMs);
  }
  steps.push({ step: 'deploy', ok: false, deployId, status: last?.status || 'timeout' });
  throw new Error(`Timeout aguardando deploy ${deployId} (último status: ${last?.status || 'desconhecido'})`);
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

export async function runRebind({
  cfg, http, env, serviceRef, repo, branch,
  deploy = false, clearCache = false, health = false, healthUrl = '',
  keepAutoDeploy = false, leaveAutoDeployOff = false,
  live = false, confirm = '', confirmInteractive = null,
  receiptPath, timeoutMs = 15 * 60 * 1000, pollMs = 5000, ownerId = '',
  verifyGitHubTarget = false,
}) {
  assertAutomationIdentity(cfg);
  if (!serviceRef) throw new Error('--service é obrigatório (id srv-* ou nome exato). Um por vez.');
  if (!repo || !/^https:\/\//.test(repo)) throw new Error('--repo deve ser URL https do repositório.');
  if (!branch) throw new Error('--branch é obrigatório.');

  const render = new RenderClient(cfg, http);
  const steps = [];
  const transitionAutoDeploy = keepAutoDeploy ? null : 'off'; // null = manter o atual

  // Estado anterior (leitura; permitida também em dry-run).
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

  const plan = [];
  if (current) plan.push({ method: 'GET', url: `${cfg.renderApiBase}/services/${current.id}` });
  plan.push({
    method: 'PATCH',
    url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}`,
    body: { repo, branch, autoDeployTrigger: targetAutoDeploy },
    note: 'PATCH não deploya automaticamente',
  });
  plan.push({ method: 'GET', url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}`, note: 'readback e comparação' });
  if (deploy) {
    plan.push({
      method: 'POST',
      url: `${cfg.renderApiBase}/services/${current?.id || serviceRef}/deploys`,
      body: { clearCache: clearCache ? 'clear' : 'do_not_clear' },
      note: 'deploy explícito + poll de status',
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
  });

  if (!live) {
    return {
      command: 'rebind', mode: 'dry-run', service: serviceRef,
      serviceId: current?.id || null, serviceName: current?.name || null,
      previous, target, deploy, healthUrl: effectiveHealthUrl || null,
      plan, steps,
      note: readError
        ? `dry-run: nenhuma escrita executada. Leitura do estado anterior falhou (${readError.message}); plano usa placeholders onde necessário.`
        : 'dry-run: nenhuma escrita executada. Para executar: --live --confirm <nome-do-serviço>.',
    };
  }

  // ---- LIVE ----
  if (readError) throw new Error(`STOP: não foi possível ler o estado anterior (${readError.message}). Nada foi alterado.`);
  const serviceName = current.name;
  let confirmed = confirm;
  if (!confirmed && confirmInteractive) confirmed = await confirmInteractive(serviceName);
  if (confirmed !== serviceName) {
    throw new Error(`CONFIRMATION_REQUIRED: --live exige confirmação digitada do nome do serviço ("${serviceName}"). Use --confirm ${serviceName} apenas em automação aprovada.`);
  }
  if (health && !effectiveHealthUrl) {
    throw new Error('STOP: --health pedido mas serviço não tem serviceDetails.url e nenhum --health-url foi dado.');
  }

  // Opcional: conferir repo/branch alvo no GitHub antes de tocar o Render.
  if (verifyGitHubTarget) {
    const parsed = parseGitHubRepoUrl(repo);
    if (!parsed) throw new Error(`STOP: --verify-github exige repo github.com, recebido ${repo}`);
    const gh = new GitHubClient(cfg, http);
    await gh.getRepo(parsed.owner, parsed.repo);
    const branchData = await gh.getBranch(parsed.owner, parsed.repo, branch);
    steps.push({ step: 'verify-github-target', ok: true, repo: `${parsed.owner}/${parsed.repo}`, branch, sha: branchData?.commit?.sha || null });
  }

  const alreadyTarget = sameGitState(current, { repo, branch, autoDeployTrigger: null }).length === 0;
  let patched = false;
  let deployWentLive = false;

  const rollback = async (reason) => {
    steps.push({ step: 'STOP', ok: false, reason });
    if (!patched) {
      steps.push({ step: 'rollback', ok: true, note: 'nada havia sido alterado' });
      return { rolledBack: true, verified: true };
    }
    try {
      await render.patchServiceGit(current.id, previous);
      const back = await render.getService(current.id);
      const diffs = sameGitState(back, previous);
      if (diffs.length) {
        steps.push({ step: 'rollback', ok: false, diffs });
        return { rolledBack: true, verified: false, diffs };
      }
      steps.push({ step: 'rollback', ok: true, restored: previous });
      // Se um deploy novo chegou a ficar live (ex.: health falhou depois),
      // PATCH de volta sozinho não restaura a versão rodando: deploy do anterior.
      if (deployWentLive) {
        const dep = await render.createDeploy(current.id, { clearCache: 'do_not_clear' });
        await pollDeploy(render, current.id, dep.id, { timeoutMs, pollMs, steps });
        steps.push({ step: 'rollback-deploy', ok: true, deployId: dep.id });
      }
      return { rolledBack: true, verified: true };
    } catch (err) {
      steps.push({ step: 'rollback', ok: false, error: err.message });
      return { rolledBack: false, verified: false, error: err.message };
    }
  };

  try {
    if (alreadyTarget && !deploy) {
      steps.push({ step: 'patch', ok: true, note: 'serviço já está no repo/branch alvo; nenhum PATCH necessário' });
    } else {
      await render.patchServiceGit(current.id, target);
      patched = true;
      steps.push({ step: 'patch', ok: true, target });
      const readback = await render.getService(current.id);
      const diffs = sameGitState(readback, target);
      if (diffs.length) throw new Error(`Divergência no readback: ${diffs.join('; ')}`);
      steps.push({ step: 'readback', ok: true, repo: readback.repo, branch: readback.branch, autoDeployTrigger: readback.autoDeployTrigger });
    }

    let deployResult = null;
    if (deploy) {
      const dep = await render.createDeploy(current.id, { clearCache: clearCache ? 'clear' : 'do_not_clear' });
      steps.push({ step: 'deploy-created', ok: true, deployId: dep.id, status: dep.status });
      deployResult = await pollDeploy(render, current.id, dep.id, { timeoutMs, pollMs, steps });
      deployWentLive = true;
    }

    if (effectiveHealthUrl) {
      await healthCheck(http, effectiveHealthUrl, { pollMs: Math.min(pollMs, 2000), steps });
    }

    // Restaurar autoDeployTrigger anterior (foi desligado só na transição).
    if (patched && !keepAutoDeploy && !leaveAutoDeployOff
        && previous.autoDeployTrigger && previous.autoDeployTrigger !== 'off') {
      const restored = { repo, branch, autoDeployTrigger: previous.autoDeployTrigger };
      await render.patchServiceGit(current.id, restored);
      const readback = await render.getService(current.id);
      const diffs = sameGitState(readback, restored);
      if (diffs.length) throw new Error(`Divergência ao restaurar autoDeploy: ${diffs.join('; ')}`);
      steps.push({ step: 'restore-autodeploy', ok: true, autoDeployTrigger: previous.autoDeployTrigger });
    }

    const receipt = appendReceipt(receiptPath, {
      command: 'rebind', result: 'ok', serviceId: current.id, serviceName,
      previous, target, deploy: deployResult ? { id: deployResult.id, status: deployResult.status, commitId: deployResult.commitId } : null,
      healthUrl: effectiveHealthUrl || null, steps,
    }, env);
    return {
      command: 'rebind', mode: 'live', result: 'ok',
      serviceId: current.id, serviceName, previous, target,
      deploy: deployResult, steps, receiptHash: receipt.hash,
    };
  } catch (err) {
    const rb = await rollback(err.message);
    const receipt = appendReceipt(receiptPath, {
      command: 'rebind', result: rb.verified ? 'rolled-back' : 'rollback-unverified',
      serviceId: current.id, serviceName, previous, target,
      error: err.message, rollback: rb, steps,
    }, env);
    const failure = new Error(`STOP: ${err.message} | rollback ${rb.verified ? 'verificado (estado anterior restaurado)' : 'NÃO verificado — intervenção humana necessária'}`);
    failure.result = {
      command: 'rebind', mode: 'live', result: rb.verified ? 'rolled-back' : 'rollback-unverified',
      serviceId: current.id, serviceName, previous, target, error: err.message,
      rollback: rb, steps, receiptHash: receipt.hash,
    };
    throw failure;
  }
}
