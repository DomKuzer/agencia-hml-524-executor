# agencia-k-transition — implementação funcional

Ferramenta Node ≥18, **zero dependências**, que executa de verdade a
transição Git dos serviços Render da Agência K quando autorizada: um
serviço por vez, dry-run por padrão, STOP + rollback automático em
qualquer divergência, recibo JSONL append-only com hash encadeado.

> Esta ferramenta não autoriza nada por si. Cada unidade exige decisão
> nominal Cyber/Governança. Sem `--live` + confirmação digitada do nome
> do serviço, nenhuma escrita acontece.

## Instalação / uso direto

```bash
cd implementacao-funcional
node --version            # >= 18
node --test "tests/*.test.mjs"        # testes com mocks locais GitHub+Render+broker
./bin/agencia-k-transition --help
# opcional: npm link  (expõe o bin agencia-k-transition)
```

## Credenciais (só via env/broker, nunca em arquivo)

```bash
export RENDER_API_KEY='...'                 # do broker/cofre, no executor autorizado
export GITHUB_TOKEN='...'                   # token de instalação do GitHub App, OU:
export GITHUB_APP_ID='...'
export GITHUB_APP_PRIVATE_KEY_PATH='/caminho/fora/do/repo/app.pem'
export GITHUB_INSTALLATION_ID='...'
export GITHUB_IDENTITY_TYPE='github-app-installation'
```

Identidade pessoal é recusada: `GITHUB_IDENTITY_TYPE=user` ou login
contendo `luciana` aborta antes de qualquer chamada de escrita. Luciana
é administrativa/excepcional, nunca automação. Permissões mínimas do
App: `metadata: read` + `contents: read` (ver `github-app-manifest.json`,
webhook inativo).

## 1. Discover (somente leitura)

```bash
./bin/agencia-k-transition discover --config alvos.json
./bin/agencia-k-transition discover --json > inventario.json
```

Inventário GitHub (repos acessíveis à instalação + permissões) e Render
(serviços, repo/branch/autoDeploy atuais, último deploy/commit, health
via `serviceDetails.url` quando houver). Só GET.

## 2. Rebind em dry-run (padrão — mostra as chamadas exatas, não escreve)

```bash
./bin/agencia-k-transition rebind \
  --service kaizen-krepair-r2-hml-preview \
  --repo https://github.com/<org>/<repo> \
  --branch main
```

Mostra método/URL/body (redigido) do PATCH, do readback, do deploy (se
`--deploy`) e do rollback condicional. Lê o estado anterior (GET) para o
plano ser exato; nenhuma escrita é executada.

## 3. Piloto live (um serviço, com autorização nominal)

```bash
./bin/agencia-k-transition rebind \
  --service kaizen-krepair-r2-hml-preview \
  --repo https://github.com/<org>/<repo> \
  --branch main \
  --verify-github \
  --live --confirm kaizen-krepair-r2-hml-preview \
  --receipt agencia-k-receipts.jsonl
```

Sequência executada:

1. Captura estado anterior (repo/branch/autoDeployTrigger).
2. PATCH `repo`/`branch` com `autoDeployTrigger: off` durante a
   transição (`--keep-autodeploy` mantém; PATCH no Render **não**
   deploya automaticamente).
3. Readback GET e comparação campo a campo. Divergência → STOP.
4. Deploy **somente** com `--deploy` explícito (POST separado), com
   poll de status até `live`/falha/timeout (`--timeout-ms`, `--poll-ms`).
5. Health check opcional (`--health` usa `serviceDetails.url`, ou
   `--health-url URL`).
6. Restaura o `autoDeployTrigger` anterior após verificação
   (`--leave-autodeploy-off` para não restaurar).
7. Grava recibo JSONL (hash encadeado, sem segredos).

Qualquer erro/divergência: **STOP + rollback** — PATCH de volta para a
origem anterior + readback de conferência (e deploy de rollback se um
deploy novo já tinha ficado `live`). Exit code ≠ 0.

Sem `--confirm`, em terminal interativo a ferramenta pede o nome do
serviço digitado. `--confirm <nome>` existe para automação aprovada —
documentado e auditável no recibo.

## 4. Rollback manual

O recibo guarda o estado anterior de cada execução. Para reverter
manualmente, rode o rebind inverso com os valores de `previous`:

```bash
./bin/agencia-k-transition receipt --file agencia-k-receipts.jsonl --verify
./bin/agencia-k-transition rebind \
  --service kaizen-krepair-r2-hml-preview \
  --repo https://github.com/<org-anterior>/<repo> \
  --branch <branch-anterior> \
  --live --confirm kaizen-krepair-r2-hml-preview
```

## 5. Broker de custódia

```bash
export BROKER_HEALTH_URL='https://<custodiante>/health'
export BROKER_ROTATE_URL='https://<custodiante>/rotate'
export BROKER_REVOKE_URL='https://<custodiante>/revoke'
export BROKER_NEW_HEALTH_URL='https://<custodiante>/new-health'

./bin/agencia-k-transition broker                                   # só verifica (leitura)
./bin/agencia-k-transition broker --rotate                          # dry-run
./bin/agencia-k-transition broker --rotate --live --confirm broker  # rotaciona + verifica substituto
./bin/agencia-k-transition broker --revoke --live --confirm broker  # só após substituto verificado
```

Sem endpoint configurado, reporta a ausência — não inventa custódia.
Revogação sem substituto verificado (health OK do novo) é recusada
(`EARLY_REVOCATION`). Rotação nunca revoga sozinha.

## Config de alvos

`alvos.example.json` traz o piloto como placeholder de nome, sem IDs
inventados: preencha `id`/`repo`/`branch` com a lista nominal
sanitizada aprovada. Config com campo sensível preenchido é recusada.

## Docker

```bash
docker build -t agencia-k-transition .
docker run --rm -e RENDER_API_KEY -e GITHUB_TOKEN agencia-k-transition discover --json
```

## Limitações honestas

- Health check é HTTP simples (2xx/3xx) na URL pública; não valida
  conteúdo, banco, disco nem Blueprint — o readback B3/B4 continua
  sendo conferência humana/Cyber sobre os mesmos IDs.
- O broker depende do endpoint do custodiante (`BROKER_*_URL`); sem ele,
  a ferramenta só reporta a ausência. O contrato esperado é
  `GET health -> {ok:true}`, `POST rotate -> {rotated:true, newHealthUrl?}`,
  `POST revoke -> {revoked:true}`.
- Deploy poll usa a lista de deploys do serviço; timeout padrão 15 min.
- Não transfere titularidade de conta Render nem vínculos
  administrativos: troca o vínculo Git (repo/branch) do serviço
  existente, preservando ID/histórico/domínios/variáveis.
- Tokens de instalação mintados via App vivem só em memória do processo.
