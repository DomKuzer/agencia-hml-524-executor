#!/usr/bin/env node
// agencia-k-transition — transição Git dos serviços Render, um por vez.
// dry-run é o PADRÃO em tudo; escrita exige --live + confirmação digitada
// do nome do serviço (--confirm <nome> só para automação aprovada).
import { createInterface } from 'node:readline/promises';
import { envConfig, loadConfig, findTarget } from './config.mjs';
import { HttpClient } from './http.mjs';
import { discover, discoverTable } from './discover.mjs';
import { runRebind, reconcileRebind } from './rebind.mjs';
import { runBroker } from './broker.mjs';
import { readReceipts, verifyReceipts, readAnchor } from './receipt.mjs';
import { redact } from './redact.mjs';
import { runCredentials, qualify16, runQualifyPilot } from './git-credentials.mjs';
import { loadAlvos16 } from './alvos.mjs';
import { signAuthorization, countersignAuthorization, verifyAuthorization, loadPublicKey, loadTrustRoot, pemFromEnvValue } from './authorization.mjs';
import { readFileSync, writeFileSync } from 'node:fs';
import { reserveAuthorizationBinding, verifyManifest, manifestFileSha256 } from './authorization-binding.mjs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HELP = `agencia-k-transition — transição Git Render (dry-run por padrão)

Comandos:
  discover [--config alvos.json] [--owner-id ID] [--health] [--allow-mint] [--json]
      Padrão: sem health e sem mint (nenhum POST).
      Inventário somente-leitura: GitHub (repos/permissões da instalação)
      + Render (serviços, repo/branch/autoDeploy, último deploy/commit, health).

  rebind --service <id|nome> --repo <url> --branch <b> [opções]
      Um serviço por vez: captura estado anterior, PATCH repo/branch
      (autoDeployTrigger off na transição), readback, deploy só com
      --deploy, health opcional, STOP+rollback em qualquer divergência.
      Opções: --deploy --clear-cache --health --health-url URL
              --keep-autodeploy --leave-autodeploy-off --verify-github
              --config alvos.json --receipt arquivo.jsonl
              --authorization arq.json --attestation arq.json
              --to-credential login --expected-owner-id ID
      Live exige allowlist dos 16 + autorização assinada Governança+Cyber
      + identidade GitHub App provada + prova de Git Credentials.
              --timeout-ms N --poll-ms N
              --live --confirm <nome-do-serviço>   (sem --live = dry-run)

  broker [--real] [--rotate] [--revoke] [--assisted] [--live --confirm broker]
      --real: adaptador real somente-leitura (kaizen-ci-broker via Render
      API; broker real NÃO tem endpoint publicado).
      BROKER_*_URL é contrato MOCK/do custodiante. --revoke --live: só com
      substituto verificado por teste funcional + autorização assinada.

  credentials qualify-pilot [--authorization arq] [--attestation arq] [--snapshot arq]
      Qualificação real somente-leitura do piloto kaizen-krepair-r2-hml-preview
      (critérios verificáveis; independência dos 16 e do broker provada).
  credentials plan|verify --service <id|nome> --repo <url> [--branch b]
              [--to-credential login] [--attestation arq]
              [--live --confirm <nome> --authorization arq]
      Plano/verificação da troca de Git Deployment Credentials (passo
      Dashboard assistido; SEM endpoint API). --live só registra o
      atestado+provas no recibo, nenhuma escrita no Render.

  authorize sign --payload arq.json [--out arq.json]
      Assina autorização Ed25519. Chave privada SÓ de
      GOVERNANCE_PRIVATE_KEY_PATH/GOVERNANCE_PRIVATE_KEY (do Governança,
      nunca gravada). Payload: decisionId, action, serviceId, from, to,
      deploy, revoke, approvers, expiresAt.
  authorize verify --artifact arq.json
      Verifica assinatura/validade/approvers com GOVERNANCE_PUBLIC_KEY(_PATH).
  authorize binding-reserve --artifact arq.json --snapshot arq.json
      Delta 7672460257, OFFLINE (sem Render): verifica autorização
      Governança+Cyber (raiz pinada) vinculada a decisão/identidade/
      SHA/snapshot/executor/nonce/manifesto e reserva o nonce no
      journal externo independente. Não autoriza live.
  manifest verify
      Verifica MANIFESTO.sha256 do pacote (conjunto exato, sem adulteração).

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
        health: Boolean(args.health),
        allowMint: Boolean(args['allow-mint']),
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
        authorizationPath: typeof args.authorization === 'string' ? args.authorization : '',
        attestationPath: typeof args.attestation === 'string' ? args.attestation : '',
        expectedOwnerId: args['expected-owner-id'] || '',
        toCredential: typeof args['to-credential'] === 'string' ? args['to-credential'] : '',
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
        real: Boolean(args.real),
        assisted: Boolean(args.assisted),
        authorizationPath: typeof args.authorization === 'string' ? args.authorization : '',
        attestationPath: typeof args.attestation === 'string' ? args.attestation : '',
      });
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    if (command === 'credentials') {
      const mode = args._[1] || 'plan';
      if (mode === 'qualify') { console.log(JSON.stringify(qualify16(loadAlvos16()), null, 2)); return 0; }
      if (mode === 'qualify-pilot') {
        const result = await runQualifyPilot({
          cfg, http, receiptPath,
          authorizationPath: typeof args.authorization === 'string' ? args.authorization : '',
          attestationPath: typeof args.attestation === 'string' ? args.attestation : '',
          snapshotPath: typeof args.snapshot === 'string' ? args.snapshot : '',
        });
        console.log(JSON.stringify(result, null, 2));
        return result.qualified ? 0 : 1;
      }
      if (!['plan', 'verify'].includes(mode)) { console.error('Uso: credentials plan|verify|qualify|qualify-pilot'); return 2; }
      const result = await runCredentials({
        cfg, http, env, mode,
        serviceRef: args.service, repo: args.repo, branch: args.branch || 'main',
        toCredential: typeof args['to-credential'] === 'string' ? args['to-credential'] : '',
        live: Boolean(args.live),
        confirm: typeof args.confirm === 'string' ? args.confirm : '',
        receiptPath,
        authorizationPath: typeof args.authorization === 'string' ? args.authorization : '',
        attestationPath: typeof args.attestation === 'string' ? args.attestation : '',
      });
      console.log(JSON.stringify(result, null, 2));
      return mode === 'verify' && !result.verified ? 1 : 0;
    }

    if (command === 'reconcile') {
      const result = await reconcileRebind({ cfg, http, serviceRef: args.service, receiptPath });
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    if (command === 'authorize') {
      const sub = args._[1];
      if (sub === 'sign') {
        if (!args.payload) { console.error('Uso: authorize sign --payload arq.json [--out arq.json]'); return 2; }
        const payload = JSON.parse(readFileSync(args.payload, 'utf8'));
        const priv = env.GOVERNANCE_PRIVATE_KEY_PATH
          ? readFileSync(env.GOVERNANCE_PRIVATE_KEY_PATH, 'utf8')
          : pemFromEnvValue(env.GOVERNANCE_PRIVATE_KEY || '');
        if (!priv) { console.error('ERRO: GOVERNANCE_PRIVATE_KEY_PATH/GOVERNANCE_PRIVATE_KEY ausente (chave só do Governança, nunca gravada).'); return 1; }
        const artifact = signAuthorization(payload, priv);
        if (args.out) writeFileSync(args.out, `${JSON.stringify(artifact, null, 2)}\n`, { mode: 0o600 });
        console.log(JSON.stringify(artifact, null, 2));
        return 0;
      }
      if (sub === 'countersign') {
        if (!args.artifact) { console.error('Uso: authorize countersign --artifact arq.json [--out arq.json]'); return 2; }
        const artifact = JSON.parse(readFileSync(args.artifact, 'utf8'));
        const priv = env.CYBER_PRIVATE_KEY_PATH
          ? readFileSync(env.CYBER_PRIVATE_KEY_PATH, 'utf8')
          : pemFromEnvValue(env.CYBER_PRIVATE_KEY || '');
        if (!priv) { console.error('ERRO: CYBER_PRIVATE_KEY_PATH/CYBER_PRIVATE_KEY ausente (chave só da Cyber, nunca gravada).'); return 1; }
        const signed = countersignAuthorization(artifact, priv, { checkpointId: args.checkpoint ? Number(args.checkpoint) : null });
        if (args.out) writeFileSync(args.out, `${JSON.stringify(signed, null, 2)}\n`, { mode: 0o600 });
        console.log(JSON.stringify(signed, null, 2));
        return 0;
      }
      if (sub === 'verify') {
        if (!args.artifact) { console.error('Uso: authorize verify --artifact arq.json'); return 2; }
        const artifact = JSON.parse(readFileSync(args.artifact, 'utf8'));
        const v = verifyAuthorization(artifact, loadPublicKey(cfg), {});
        console.log(JSON.stringify({ artifact: { decisionId: artifact.decisionId, action: artifact.action, serviceId: artifact.serviceId, expiresAt: artifact.expiresAt }, ...v }, null, 2));
        return v.ok ? 0 : 1;
      }
      if (sub === 'binding-reserve') {
        if (!args.artifact || !args.snapshot) { console.error('Uso: authorize binding-reserve --artifact arq.json --snapshot arq.json'); return 2; }
        const artifact = JSON.parse(readFileSync(args.artifact, 'utf8'));
        const snapshot = JSON.parse(readFileSync(args.snapshot, 'utf8'));
        const pkgRoot = dirname(dirname(fileURLToPath(import.meta.url)));
        const manifestSha256 = typeof args.manifest === 'string' ? args.manifest : manifestFileSha256(pkgRoot);
        const result = reserveAuthorizationBinding({
          artifact, governancePublicKey: loadPublicKey(cfg), trustRoot: loadTrustRoot(cfg),
          snapshot, manifestSha256, receiptPath,
          journalDir: cfg.evidenceAnchorDir, genesisDecisionId: cfg.evidenceGenesisDecisionId,
          env, action: artifact.action, serviceId: artifact.serviceId,
          workspaceId: artifact.workspaceId, identity: artifact.identity,
          sha: artifact.to?.sha, executor: artifact.executor,
        });
        console.log(JSON.stringify(result, null, 2));
        return 0;
      }
      console.error('Uso: authorize sign|verify|countersign|binding-reserve');
      return 2;
    }

    if (command === 'manifest') {
      const pkgRoot = dirname(dirname(fileURLToPath(import.meta.url)));
      const text = readFileSync(`${pkgRoot}/MANIFESTO.sha256`, 'utf8');
      const v = verifyManifest(pkgRoot, text);
      console.log(JSON.stringify({ manifestSha256: manifestFileSha256(pkgRoot), ...v }, null, 2));
      return v.ok ? 0 : 1;
    }

    if (command === 'receipt') {
      const verification = verifyReceipts(receiptPath, { externalAnchorDir: cfg.evidenceAnchorDir, requireExternalAnchor: Boolean(args['require-external-anchor']) });
      const entries = readReceipts(receiptPath);
      const tail = args.tail ? Number(args.tail) : entries.length;
      console.log(JSON.stringify({
        file: receiptPath, verification, anchor: readAnchor(receiptPath),
        entries: args.anchor ? [] : entries.slice(-tail),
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
