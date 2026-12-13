import { GitHubClient } from './github.mjs';
import { RenderClient } from './render.mjs';
import { assertAutomationIdentity } from './identity.mjs';
import { diffTargetsVsInventory, loadAlvos16 } from './alvos.mjs';

// discover: SOMENTE leitura (GET). Inventário GitHub + Render.
export async function discover({ cfg, http, config, ownerId, health = false, allowMint = false }) {
  assertAutomationIdentity(cfg);
  const result = {
    mode: 'read-only',
    generatedAt: new Date().toISOString(),
    github: { configured: false, tokenSource: null, repositories: [], note: null },
    render: { configured: Boolean(cfg.renderApiKey), services: [], note: null },
    targets: (config?.services || []).map((s) => ({ name: s.name, id: s.id || null, repo: s.repo || null, branch: s.branch || null })),
  };

  const gh = new GitHubClient(cfg, http);
  try {
    // Sem mint por padrão (VKB #5): discover é leitura; mint é POST.
    // Só usa token já presente; --allow-mint explícito para mintar.
    if (!gh.token && !allowMint) {
      result.github.note = 'Sem GITHUB_TOKEN presente e mint não autorizado (--allow-mint): inventário GitHub não coletado. Nenhum POST feito.';
      throw Object.assign(new Error('skip-github'), { skip: true });
    }
    const repos = await gh.listInstallationRepositories();
    if (repos === null) {
      result.github.note = 'Sem GITHUB_TOKEN nem GitHub App (GITHUB_APP_ID+GITHUB_APP_PRIVATE_KEY_PATH): inventário GitHub não coletado.';
    } else {
      result.github.configured = true;
      result.github.tokenSource = gh.tokenSource;
      result.github.repositories = repos;
    }
  } catch (err) {
    if (!err.skip) result.github.note = `Erro GitHub: ${err.message}`;
  }

  if (!cfg.renderApiKey) {
    result.render.note = 'RENDER_API_KEY ausente: inventário Render não coletado.';
    result.diff = null;
    return result;
  }
  const render = new RenderClient(cfg, http);
  const services = await render.listServices(ownerId || config?.ownerId);
  for (const svc of services) {
    let lastDeploy = null;
    try {
      const deploys = await render.listDeploys(svc.id, 1);
      lastDeploy = deploys[0] || null;
    } catch (err) {
      lastDeploy = { error: err.message };
    }
    let healthResult = null;
    if (health && svc.url) {
      try {
        const { status } = await http.get(svc.url, { timeoutMs: 5000 });
        healthResult = { url: svc.url, status, ok: status >= 200 && status < 400 };
      } catch (err) {
        healthResult = { url: svc.url, ok: false, error: err.message };
      }
    }
    result.render.services.push({
      id: svc.id, name: svc.name, type: svc.type, repo: svc.repo, branch: svc.branch,
      autoDeployTrigger: svc.autoDeployTrigger, url: svc.url, suspended: svc.suspended,
      lastDeploy, health: healthResult,
    });
  }
  // Diff config × inventário: config do operador se dada, senão a
  // allowlist nominal dos 16 (alvos-16.json).
  const diffTargets = (config?.services?.length ? config.services : loadAlvos16().services);
  result.diffSource = config?.services?.length ? 'config' : 'alvos-16.json';
  result.diff = diffTargetsVsInventory(diffTargets, result.render.services);
  return result;
}

export function discoverTable(result) {
  const lines = [];
  lines.push('== GitHub (instalação) ==');
  if (!result.github.configured) lines.push(result.github.note || 'não configurado');
  else {
    lines.push(`token: ${result.github.tokenSource} | repos acessíveis: ${result.github.repositories.length}`);
    for (const r of result.github.repositories) {
      const perms = r.permissions ? Object.entries(r.permissions).filter(([, v]) => v).map(([k]) => k).join(',') : '-';
      lines.push(`  ${r.fullName}  ${r.private ? 'privado' : 'público'}  branch=${r.defaultBranch || '-'}  permissões=${perms}`);
    }
  }
  lines.push('== Render (serviços) ==');
  if (!result.render.configured) lines.push(result.render.note || 'não configurado');
  else {
    for (const s of result.render.services) {
      const dep = s.lastDeploy ? `${s.lastDeploy.status || '?'}@${(s.lastDeploy.commitId || '-').slice(0, 12)}` : '-';
      const h = s.health ? (s.health.ok ? `health=${s.health.status}` : 'health=FALHA') : 'health=-';
      lines.push(`  ${s.name}  ${s.id}  repo=${s.repo || '-'}  branch=${s.branch || '-'}  autoDeploy=${s.autoDeployTrigger || '-'}  deploy=${dep}  ${h}`);
    }
  }
  if (result.diff) {
    lines.push(`== Diff ${result.diffSource} × inventário ==`);
    lines.push(`  matched=${result.diff.matched.length} missing=${result.diff.missing.length} extra=${result.diff.extra.length} divergences=${result.diff.divergences.length}`);
    for (const m of result.diff.missing) lines.push(`  MISSING ${m.name} ${m.id || ''}`);
    for (const e of result.diff.extra) lines.push(`  EXTRA ${e.name} ${e.id}`);
    for (const d of result.diff.divergences) lines.push(`  DIVERGE ${d.name}: ${d.diffs.join('; ')}`);
  }
  return lines.join('\n');
}
