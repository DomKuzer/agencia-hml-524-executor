#!/usr/bin/env node
// agencia-k-transition — transição Git dos serviços Render, um por vez.
// dry-run é o PADRÃO em tudo; escrita exige --live + confirmação digitada
// do nome do serviço (--confirm <nome> só para automação aprovada).
import { createInterface } from 'node:readline/promises';
import { envConfig, loadConfig, findTarget } from './config.mjs';
import { HttpClient } from './http.mjs';
import { discover, discoverTable } from './discover.mjs';
import { runRebind } from './rebind.mjs';
import { runBroker } from './broker.mjs';
import { readReceipts, verifyReceipts } from './receipt.mjs';
import { redact } from './redact.mjs';

const HELP = `agencia-k-transition — transição Git Render (dry-run por padrão)

Comandos:
  discover [--config alvos.json] [--owner-id ID] [--no-health] [--json]
      Inventário somente-leitura: GitHub (repos/permissões da instalação)
      + Render (serviços, repo/branch/autoDeploy, último deploy/commit, health).

  rebind --service <id|nome> --repo <url> --branch <b> [opções]
      Um serviço por vez: captura estado anterior, PATCH repo/branch
      (autoDeployTrigger off na transição), readback, deploy só com
      --deploy, health opcional, STOP+rollback em qualquer divergência.
      Opções: --deploy --clear-cache --health --health-url URL
              --keep-autodeploy --leave-autodeploy-off --verify-github
              --config alvos.json --receipt arquivo.jsonl
              --timeout-ms N --poll-ms N
              --live --confirm <nome-do-serviço>   (sem --live = dry-run)

  broker [--rotate] [--revoke] [--live --confirm broker] [--receipt arq]
      Sem flags: verifica custódia (BROKER_HEALTH_URL) somente-leitura.
      --rotate --live: rotaciona e verifica health do substituto.
      --revoke --live: só com substituto verificado; sem isso recusa.

  receipt [--file arquivo.jsonl] [--verify] [--tail N]
      Mostra/verifica a cadeia de hashes do recibo JSONL append-only.

Env: RENDER_API_KEY, GITHUB_TOKEN (instalação) ou
     GITHUB_APP_ID+GITHUB_APP_PRIVATE_KEY_PATH+GITHUB_INSTALLATION_ID,
     RENDER_API_BASE/GITHUB_API_BASE (mocks), BROKER_HEALTH_URL,
     BROKER_ROTATE_URL, BROKER_REVOKE_URL, BROKER_NEW_HEALTH_URL.
     Identidade pessoal (GITHUB_IDENTITY_TYPE=user ou login luciana) é recusada.
`;

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) { args[key] = next; i++; }
      else args[key] = true;
    } else args._.push(a);
  }
  return args;
}

async function promptConfirm(serviceName) {
  if (!process.stdin.isTTY) return '';
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await rl.question(`Digite o nome exato do serviço para confirmar a escrita LIVE (${serviceName}): `);
    return answer.trim();
  } finally { rl.close(); }
}

export async function main(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv);
  const command = args._[0];
  const cfg = envConfig(env);
  const http = new HttpClient({ env });
  const receiptPath = args.receipt || args.file || cfg.receiptPath;

  if (!command || command === 'help' || args.help) {
    console.log(HELP);
    return 0;
  }

  try {
    if (command === 'discover') {
      const config = loadConfig(args.config);
      const result = await discover({
        cfg, http, config,
        ownerId: args['owner-id'] || '',
        health: !args['no-health'],
      });
      if (args.json) console.log(JSON.stringify(result, null, 2));
      else {
        console.log(discoverTable(result));
        console.log('\n--- JSON ---');
        console.log(JSON.stringify(result, null, 2));
      }
      return 0;
    }

    if (command === 'rebind') {
      const config = loadConfig(args.config);
      const target = findTarget(config, args.service);
      const result = await runRebind({
        cfg, http, env,
        serviceRef: args.service || target?.id || target?.name,
        repo: args.repo || target?.repo,
        branch: args.branch || target?.branch,
        deploy: Boolean(args.deploy ?? target?.deploy),
        clearCache: Boolean(args['clear-cache']),
        health: Boolean(args.health),
        healthUrl: args['health-url'] || target?.healthUrl || '',
        keepAutoDeploy: Boolean(args['keep-autodeploy']),
        leaveAutoDeployOff: Boolean(args['leave-autodeploy-off']),
        verifyGitHubTarget: Boolean(args['verify-github']),
        live: Boolean(args.live),
        confirm: typeof args.confirm === 'string' ? args.confirm : '',
        confirmInteractive: promptConfirm,
        receiptPath,
        timeoutMs: args['timeout-ms'] ? Number(args['timeout-ms']) : undefined,
        pollMs: args['poll-ms'] ? Number(args['poll-ms']) : undefined,
        ownerId: args['owner-id'] || config.ownerId || '',
      });
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    if (command === 'broker') {
      const result = await runBroker({
        cfg, http, env,
        rotate: Boolean(args.rotate),
        revoke: Boolean(args.revoke),
        live: Boolean(args.live),
        confirm: typeof args.confirm === 'string' ? args.confirm : '',
        receiptPath,
      });
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    if (command === 'receipt') {
      const verification = verifyReceipts(receiptPath);
      const entries = readReceipts(receiptPath);
      const tail = args.tail ? Number(args.tail) : entries.length;
      console.log(JSON.stringify({
        file: receiptPath, verification,
        entries: entries.slice(-tail),
      }, null, 2));
      return verification.ok ? 0 : 1;
    }

    console.error(`Comando desconhecido: ${command}\n\n${HELP}`);
    return 2;
  } catch (err) {
    if (err.result) console.log(JSON.stringify(err.result, null, 2));
    console.error(redact(`ERRO: ${err.message}`, env));
    return 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().then((code) => { process.exitCode = code; });
}
