# agencia-k-transition — implementação funcional (FINAL FUNCTIONAL CLOSURE ONE)

Ferramenta Node ≥18, **zero dependências**, para a transição Git dos 16
serviços Render da Agência K quando autorizada: um serviço por vez,
dry-run por padrão, STOP + rollback em qualquer divergência, recibo
JSONL append-only com hash encadeado.

> Esta ferramenta não autoriza nada por si. Autorização vigente é só
> preparação documental; piloto U2 não autorizado. Nenhum live foi
> executado por esta entrega; testes usam mocks locais rotulados.

## O que é real, mock, assistido

| Parte | Natureza |
|---|---|
| `alvos-16.json` | **Real (baseline)**: 16 serviços nome/id/repo origem/branch (null onde ausente) do checkpoint PR #524 `7663811924`; 16/16 Git Credentials = VKB, 0/16 rebind; Render GitHub App `136626272` em vkb-lab (All repositories); em kaizen-OS **não consta** Render app. |
| Discover / readback / PATCH repo-branch / deploy / poll | **Real via API** quando executado com credenciais (Render API + GitHub API). Nos testes, mock local. |
| Identidade institucional | **Real via GitHub API**: `GET /app` + `GET /app/installations/{id}` + mint escopado. Autodeclaração de env não prova nada. |
| Autorização Governança+Cyber | **Real local**: artefato Ed25519 assinado pelo Governança, verificado localmente. Nos testes, chave efêmera de fixture. |
| Troca de Git Deployment Credentials | **Assistida (humana, Dashboard)** — ver limite provado abaixo. A ferramenta checa precondições, exige atestado assinado (quem/quando) e prova indireta; não executa a troca. |
| Broker `kaizen-ci-broker` | Serviço **real** (`srv-dc40tfgu01pc73ei3sl0`, worker Docker ocioso `sleep infinity`, único com env `RENDER_API_KEY` por nome, GitHub App homônima instalação `186093496`) mas **sem endpoint HTTP/URL/health publicado**. Adaptador real = somente leitura (`broker --real`). Contrato `BROKER_*_URL` é **MOCK/do custodiante**, rotulado como tal no código e na saída. Rotação/revogação = passo assistido do custodiante com atestado assinado. |
| Testes | **MOCK fiel**: PATCH repo sem credencial com acesso ⇒ deploy falha; App/instalação/autorizações/atestados são fixtures efêmeras em tmp. |

## Limite provado: Git Credentials não têm endpoint API

Fontes oficiais Render (`render.com/docs/git-provider`,
`render.com/docs/login-settings`,
`api-docs.render.com/reference/update-service`):

- `PATCH /v1/services/{id}` com repo/branch **não troca** Git
  Credentials (não há campo de credencial) e não deploya sozinho.
- **Nenhum endpoint API documentado** troca Git Deployment Credentials
  de conta/serviço.
- Troca real é Dashboard: novo titular conecta a conta Git em
  *Account Settings → Account Security → Git Deployment Credentials →
  Add credential*; Render GitHub App instalada na org com o repo em
  *Repository access*; nova credencial com acesso ao repo **antes**;
  depois *Settings do serviço → atualizar Git credentials*.
- *Edit Source* (Build → Source → Edit) troca repo/imagem e deploya;
  não troca credencial.

Consequência no código: rebind live para org ≠ credencial atual só
prossegue com (1) atestado Ed25519 assinado do passo Dashboard,
(2) Render app comprovada na org alvo incluindo o repo (baseline ou
GitHub API quando o token permite), (3) leitura do repo alvo só com
token da nova instalação; se a API expuser campo de credencial no raw
e ele divergir, STOP. Conclusão sem prova não é declarada.

## Gates obrigatórios do caminho live

1. Confirmação digitada do nome do serviço (`--confirm` só automação aprovada).
2. **Allowlist dos 16** (`alvos-16.json`): nome + id conferem; fora da
   lista, STOP. Repo/branch/credencial alvo só via autorização assinada
   (args de CLI sozinhos não sobrescrevem).
3. **Autorização assinada** Governança+Cyber (Ed25519): `decisionId`,
   `action`, `serviceId`, `from`, `to`, `deploy`, `revoke`,
   `approvers`, `issuedAt`, `expiresAt`, `nonce` (replay contra recibos
   recusado). Vale para `rebind`, `broker-rotate`, `broker-revoke` e
   `credentials`.
4. **Identidade provada**: PAT pessoal (`ghp_`/`github_pat_`/`gho_`/`ghu_`)
   recusado mesmo se o env mentir; `GET /app` (slug/id), instalação em
   conta **Organization**, permissões só leitura, mint escopado
   `repository_ids` + `contents/metadata: read`; Luciana/pessoa
   recusada; `expectedOwnerId` do Render conferido. Prova vai ao recibo.
5. **Prova de Git Credentials** (acima) quando a org muda.
6. Execução: `patched=true` antes do PATCH com reconciliação via GET em
   erro; readback com retry curto; deploy só com `--deploy`, poll
   **só pelo deployId exato**, commit do deploy **== SHA da branch
   alvo**; health opcional; restaura `autoDeployTrigger`.
7. Erro/divergência: STOP + rollback repo/branch verificado; credencial
   anterior é passo Dashboard assistido com a mesma prova (atestado de
   retorno) — sem ele, rollback de credencial é declarado **não
   verificado**, nunca maquiado.

Broker: health exige 2xx com `{ok:true}` (2xx vazio não verifica);
health antigo **nunca** conta como substituto; substituto não
verificado = STOP com exit ≠ 0; revogação só após substituto verificado
por teste funcional (nova chave lê o workspace Render e/ou nova
instalação lê o repo), com autorização assinada.

## Comandos

```bash
node --test tests/*.test.mjs        # ou: npm test
./bin/agencia-k-transition --help

# Discover somente-leitura + diff alvos-16 × inventário
./bin/agencia-k-transition discover --json

# Rebind dry-run (padrão; mostra plano e gates, não escreve)
./bin/agencia-k-transition rebind --service kaizen-krepair-r2-hml-preview \
  --repo https://github.com/<org>/<repo> --branch main --deploy

# Autorização (Governança assina; chave privada só de env/arquivo dele)
GOVERNANCE_PRIVATE_KEY_PATH=/caminho/governanca.pem \
  ./bin/agencia-k-transition authorize sign --payload payload.json --out autorizacao.json
./bin/agencia-k-transition authorize verify --artifact autorizacao.json

# Git Credentials: plano/verificação da troca assistida (dry-run/leitura)
./bin/agencia-k-transition credentials plan   --service <id|nome> --repo <url> --branch main
./bin/agencia-k-transition credentials verify --service <id|nome> --repo <url> --branch main
# credentials --live só registra atestado+provas no recibo (sem escrita Render)

# Piloto live (um serviço; exige todos os gates acima)
./bin/agencia-k-transition rebind --service kaizen-krepair-r2-hml-preview \
  --repo https://github.com/<org>/<repo> --branch main --deploy --health \
  --authorization autorizacao.json --attestation atestado-dashboard.json \
  --live --confirm kaizen-krepair-r2-hml-preview --receipt agencia-k-receipts.jsonl

# Broker: adaptador real somente-leitura / contrato mock / assistido
./bin/agencia-k-transition broker --real
./bin/agencia-k-transition broker --rotate --live --confirm broker
./bin/agencia-k-transition broker --revoke --assisted --live --confirm broker

./bin/agencia-k-transition receipt --file agencia-k-receipts.jsonl --verify
```

Env principais: `RENDER_API_KEY`, `EXPECTED_OWNER_ID`,
`GITHUB_APP_ID` + `GITHUB_APP_PRIVATE_KEY_PATH` + `GITHUB_INSTALLATION_ID`
(obrigatórios p/ live), `GITHUB_REPOSITORY_IDS`,
`GOVERNANCE_PUBLIC_KEY(_PATH)`, `AUTHORIZATION_PATH|DIR`,
`ATTESTATION_PATH|DIR`, `BROKER_SUBSTITUTE_RENDER_API_KEY`,
`BROKER_SUBSTITUTE_GITHUB_TOKEN`/`_REPO`, `RECEIPT_PATH`. Segredos só
via env/cofre, nunca em arquivo/recibo/log (redação ativa). Ver
`.env.example`.

## Veredito B1 honesto

Critério B1: 14/14 vínculos + zero dependência crítica desconhecida +
substitutos comprovados + recuperação demonstrada + Cyber aceita +
Governança aprova mudanças específicas.

**Não atingido.** Esta entrega fecha as lacunas de código (allowlist,
identidade provada, autorização verificável, prova de credencial,
readback/rollback, broker real×mock) e as prova com mocks fiéis, mas:
0/16 rebind executado, Render app ausente em kaizen-OS na baseline,
broker real sem endpoint e chave atual não certificada, substitutos e
recuperação não demonstrados em ambiente real, e nenhuma autorização
Governança/Cyber real emitida (autorização vigente: só preparação
documental; piloto U2 não autorizado). B1 depende dessas ações humanas
e de execução autorizada serviço a serviço — a ferramenta agora recusa
declarar qualquer uma delas sem prova.

## Docker

```bash
docker build -t agencia-k-transition .
docker run --rm -e RENDER_API_KEY agencia-k-transition discover --json
```

## Correção VKB checkpoint 7665095613 (13/12/2026)

Cinco impedimentos da revisão estática de `33833048`, corrigidos sobre
esta implementação (regressões em `tests/vkb-7665095613.test.mjs`):

1. **Git Credentials/qualificação** — `credentials qualify`: matriz
   executável 16 serviços / 5 repos de origem / branches conhecidas e
   ausentes, Render GitHub App por org, bloqueio por serviço.
   Mecanismo suportado = Dashboard (acima); Edit Source proibido como
   substituto. Alternativa funcional mínima documentada na saída do
   qualify: serviço image-backed (imagem prebuilt de registry da org
   independente) com impacto/custo/recuperação — decisão
   Governança+Cyber, não executada. Manifesto de App própria Read não
   é apresentado como integração nativa Render.
2. **Autorização vinculada** — artefato Ed25519 tem de trazer
   `workspaceId`, `identity {appId, installationId, accountLogin}` e
   `to.sha` idênticos ao lido/provado (fail-closed; ausência recusa),
   além de escopo/validade/nonce único. Owner do serviço obrigatório
   e conferido. `--confirm` do executor é só reconhecimento; sem
   autorização vinculada, STOP sem escrita.
3. **Efeito incerto** — estado anterior + SHA live gravados em recibo
   `intent` durável (fsync+âncora, consome nonce) antes da escrita.
   Timeout de deploy, POST deploy 5xx/rede e PATCH indeterminado =
   `uncertain`: STOP **sem nova mutação**; recuperação só após
   `reconcile` (somente leitura, ID/SHA) + nova autorização. Deploy
   forward e rollback fixam `commitId` (SHA autorizado / SHA anterior
   capturado), nunca branch latest. Poll só pelo deployId exato.
4. **Broker** — rotate+revoke na mesma execução proibido. Health só
   verifica com identidade (`serviceId/consumer/version/custodian`)
   conferindo com o substituto autorizado; 2xx anônimo não verifica.
   Revogação exige prova por consumidor + recibo de proveniência
   assinado (consumer/version/custodian) antes de revogar.
5. **Recibo/discover** — append com lock exclusivo, fsync e âncora
   externa `{count,lastHash}` (`receipt --anchor` para copiar à PR);
   truncamento/recriação detectado e append recusado. `discover`
   padrão não minta token (nenhum POST) nem chama health; opt-in
   `--allow-mint` / `--health`.

B1 continua **não encerrado** sem aceite VKB/Cyber/Governança:
0/16 rebind, Render GitHub App ausente em kaizen-OS na baseline,
piloto U2 sem autorização nominal. Nenhum live executado.

## Convergência VKB 7671705692 + Cyber 7671830465 (13/12/2026)

Correção consolidada sobre `b802fbb4`, mesmos cinco resíduos, sem
ferramenta paralela (regressões em `tests/convergence.test.mjs`;
suíte total 58/58 = 48 anteriores preservadas + 10 novas):

1. **Git/binding real do piloto** — `credentials qualify-pilot`
   (somente leitura) qualifica só `kaizen-krepair-r2-hml-preview`
   (`srv-dbudrehsrm7s73eimq2g`, static_site, workspace
   `tea-d8cu13jtqb8s739adr50`, repo privado `vkb-lab/kaizen-prisma`,
   branch `mission/krepair-r2-media-scale-v1-hml-20261116`, autoDeploy
   off) por critérios verificáveis: identidade nativa real atestada no
   painel (conta id/login/tipo — User independente elegível,
   credential ID, installation ID, repo ID, seleção incluindo o repo,
   acesso exato read, recuperação, vínculo anterior preservado),
   snapshot, autorização nominal e journal externo. Baseline, nome de
   org, mint de app própria e JWT da app oficial Render **não** provam
   binding (JWT recusado). Image-backed não se aplica ao static_site.
   **Independência provada**: escopo de um serviceId, ação sem
   PATCH/deploy/revoke; migrar os 16 e rotacionar o broker não são
   precondições do piloto.
2. **Autorização** — raiz de confiança pinada fora do executor
   (`TRUST_ROOT_PATH` + `TRUST_ROOT_SHA256` publicado em checkpoint
   imutável da PR #524/Event Bridge One), contra-assinatura Ed25519 da
   Cyber ou `cyberOpinion` idêntico ao parecer pinado (approvers
   strings não bastam), executor nominal, atestado estrito com vínculo
   completo e validade obrigatória, reserva atômica do nonce antes de
   qualquer efeito (inclusive passo Dashboard).
3. **Rollback** — snapshot (deploy ID/SHA/fonte/autoDeploy/credencial
   anterior) obrigatório antes de mutação; leitura falha após efeito =
   incerto sem nova mutação; restauração de autoDeploy com mesma
   incerteza; deploy de recuperação só com autorização específica;
   rollback integral só PASS com credencial verificada. Piloto de
   credencial: nenhum PATCH repo/branch nem deploy.
4. **Broker** — proveniência por workspace/consumidor/versão/custodiante
   exatos, health MOCK nunca autoriza live, intent+nonce reservados
   antes do POST, incerteza sem retry mutante, endpoint `env-vars`
   removido da ferramenta (pode retornar valores; presença só por
   recibo sanitizado do custodiante). Sem endpoint certificado:
   nenhum rotate/revoke executado.
5. **Evidência** — journal/âncora externa obrigatória no live
   (`EVIDENCE_ANCHOR_DIR` sob custodiante independente, genesis só com
   `EVIDENCE_GENESIS_DECISION_ID`), fail-closed se ausente, reserva
   transacional de nonce sob lock, regressões de concorrência e perda
   simultânea.

Critérios de execução do piloto e ações humanas restantes são saída do
próprio `credentials qualify-pilot`. B1 continua **não encerrado**:
0/16 rebind, identidade nativa do piloto ainda não provada no painel,
piloto sem autorização nominal, broker sem endpoint certificado.

## Delta 7672460257 — autorização concluída e testada sem Render (14/12/2026)

Disposição VKB 7697106557: compatibilidade GitHub Read + seletor
exclusivo da fixture = PASS documental com limitação; custódia
independente = BLOCKED BY CURRENT RESOURCES. Não conectar Git na
Agência, não alterar MFA/recuperação, não repetir seletor, nenhuma
ação adicional da Luciana. B1 PARTIAL (0/5, 0/16); U2 real/B2–B4 NO-GO.

Entrega nos repos próprios da Agência (`src/authorization-binding.mjs`,
regressões `tests/delta-7672460257.test.mjs`):

- **Manifesto SHA-256** do pacote com verificação de conjunto exato
  (`manifest verify`): arquivo adulterado, extra ou ausente reprova.
- **Vínculo executável** num único `bindingHash`: decisão, identidade
  (appId/installationId/accountLogin), SHA alvo, digest do snapshot
  anterior (deployId/commitId/repo/branch/autoDeploy/credencial
  anterior), executor nominal, nonce, `manifestSha256` e fingerprint
  da raiz de confiança pinada. A autorização assinada agora também é
  recusada se `snapshotSha256`/`manifestSha256` divergirem do artefato.
- **Raiz/journal/reserva independentes**: `authorize binding-reserve`
  verifica Governança + contra-assinatura Cyber contra a raiz pinada
  fora do executor e reserva nonce+intent transacionalmente no
  journal externo do custodiante (`EVIDENCE_ANCHOR_DIR`, genesis
  autorizado), antes de qualquer efeito; replay recusado; cadeia e
  âncora verificadas após a reserva. Tudo offline — nenhum Render
  tocado, nenhum live autorizado (`liveAuthorized: false`).

```bash
./bin/agencia-k-transition manifest verify
./bin/agencia-k-transition authorize binding-reserve \
  --artifact autorizacao.json --snapshot snapshot.json --receipt recibos.jsonl
```
