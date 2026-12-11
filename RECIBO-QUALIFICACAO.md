# Recibo sanitizado de qualificação — candidato operacional #524

Data: 2026-12-10. Checkpoint: VKB 7589383421. **Revisão candidata local, não publicada.**
Sem deploy, sem credenciais reais, sem sandbox novo, sem custo, sem teste autenticado real.

## (a) Readback dos serviços existentes (conhecido, não reconsultado nesta etapa)
- Cloudflare `agencia-hml-524-gateway`: versão ativa reportada Hello World `860c9499`,
  100% Ready, 2026-12-10 01:10:31 UTC, publicador `rogger.rep+agencia-hml-524@gmail.com`,
  conta `d2b47d6a7b63c0292a45741d8ad3cc7e`. Gateway funcional existia só em prévia.
  Esta candidata traz o `cloudflare/worker.js` funcional que substituiria o Hello World
  somente após aceites. Permissões vigentes de deploy/rede: não reconfirmadas nesta etapa.
- Render `agencia-hml-524-executor` (`srv-dcclv0ivcj2c73c554fg`, workspace
  `tea-dcckldp42hec73dofi50`, Free): deploy `dep-dcclv12vcj2c73c5563g`, SHA ativo
  `b1ff6d95067d5cfde82097cb35f72b4879b1fed8`, health dry-run. Único membro/admin conhecido
  `rogger.rep+agencia-hml-524@gmail.com` (criar/publicar). Ator do deploy e identidade
  efetiva do processo Render: não comprovados. GetService nas conexões VKB/Cyber retornou
  404 (limite de acesso observado, não inexistência).

## (b) Identidade runtime e separação administrativa
- Agência separada da solicitante; contas Cloudflare/Render da agência distintas das do
  VKB/Cyber (404 observado nos inventários deles). Rogger = aprovador da agência;
  `vkb-lab` = aceite técnico da solicitante; Cyber revisa independentemente.
- Identidade do processo no Render: não comprovada (plataforma não expõe UID do processo
  no plano free); UID 999 é prova local antiga, não identidade Render.
- Executor não detém chaves de deploy/rede: código sem credencial de Cloudflare/Render;
  chaves HMAC e refs A/B só por secret bindings do administrador.

## (c) Revisão de código candidata (diff vs b1ff6d9)
- `executor.py` dry-run (1.163 bytes, só /health + check-destination) → executor de
  contrato: binding A/B (HEAD organization_members/channel_connections, token_secret_ref
  só HEAD sem corpo), login password, GET /auth/v1/user, refresh, logout scope=local,
  intenção assinada HMAC de uso único (jti+janela 120s), anti-replay, recibos assinados
  HMAC, reconciliação de efeito incerto sem retry cego, health sem segredo, modo
  sintético/mock, live bloqueado sem gates VKB+Cyber+custódia. Fala só com o gateway.
- `cloudflare/worker.js` Hello World → gateway de contrato fechado (métodos/rotas/query
  exatos, host único HML, redirect recusado, HEAD sem corpo), autenticação do chamador
  por intenção assinada, uso único/anti-replay, recibo assinado em header.
- Hashes SHA-256: executor.py `096a038cbcc3f2f031161b53686cf38f1459ea34d05fb6eb4ea5151acc9575ee`;
  worker.js `99e182a2761c94a5ff79f3ba7671af747042e20b3b6ee1ba74903a45b1dd02a5`;
  contrato.py `74991c53766c7435edde9498f3e2dc5e33d96b3f3bdaf740d985cb488fa030ba`.
- Runner canônico `0f6a37dc3aac4052e4c2e9a79430ee83aa4b67b3` (blob
  `93bc6104404c4416104018da87cb2be2baad2abc`): arquivo não localizado por caminho via
  conector nesta etapa; implementação pelo contrato descrito em 7463040851/7589383421.
  Equivalência de código com o canônico NÃO declarada; VKB pode pinar/diffar.
- Regressões sintéticas executadas: Python 7/7 OK (contrato, fluxo A/B completo,
  identidade fora A/B, live bloqueado, efeito incerto, uso único, sanitização);
  Worker Node OK (sem intenção 401, intenção válida+recibo, replay 401, redirect 502,
  health, concorrência 20× mesmo jti = 1 sucesso/19 replay, persistência após reinício
  simulado sobre o mesmo backing, fail-closed 503 sem binding, limpeza de expirados).
  Upstream fictício, nenhuma rede real.

## (d) Política de saída externa — capacidade ausente precisa
- Render free (web service) **não impõe egress allowlist por destino**; o Cloudflare
  Worker valida o que passa por ele, mas **não impede saída direta do processo Render**
  para outros destinos. Logo, na infraestrutura atual não há fronteira externa que
  confine todo o tráfego do executor ao host/contrato HML. Allowlist no código é
  controle interno, não política externa (como registrou o VKB).
- Alternativa mínima sem custo adicional: (1) executor configurado para falar só com o
  gateway + intenção assinada de uso único verificada no gateway (implementado) reduz a
  superfície, mas não prova confinamento; (2) confinamento comprovável exige fronteira
  fora do processo: host administrado com firewall por UID (desenho Oracle/nftables já
  preparado no pacote v2) ou plano/serviço com egress policy — ambos fora do escopo
  sem custo/sem contratação desta etapa. Declarado como lacuna, não como PASS.

## (e) Custódia A/B (mecanismo, sem valores)
- Mecanismo candidato: secret bindings do administrador (Render env secrets + Cloudflare
  secrets), referências por nome no código, leitura só no momento da chamada, nunca em
  repo/log/recibo; identidades CC524 dedicadas A/B exclusivas.
- Lacunas: custodiante institucional não confirmado nem aceitou formalmente; exclusividade
  CC524 e ausência de acesso não autorizado não comprovadas. Durabilidade do anti-replay
  endereçada em código pelo DO SQLite (seção f), ainda não implantada/provada no runtime.

## (f) Durabilidade do anti-replay — Durable Objects + SQLite (delta 2026-12-10)
- Autoridade de uso único: classe `AntiReplayDO` (binding `ANTI_REPLAY`, migration
  `new_sqlite_classes` no `wrangler.toml`), instância única global
  (`idFromName("agencia-hml-524-anti-replay")`), single-threaded por id.
- Tabela SQLite `consumed_jti(jti TEXT PRIMARY KEY, exp INTEGER, consumed_at INTEGER)`
  + índice em `exp`. Consumo atômico antes do upstream: `INSERT OR IGNORE` dentro de
  `transactionSync` quando disponível; `rowsWritten=1` vence, `0` = replay (401).
  Reutilização rejeitada mesmo após reinício de isolate/objeto (SQLite persistente do DO).
- Limpeza: deleta `exp <= agora-3600` a cada consumo (retenção de 1h após expiração,
  além da janela de intenção de 120s) e via `alarm()` opcional.
- KV **não** é usado como autoridade (consistência eventual). Sem binding ou erro do DO:
  fail-closed 503, upstream não chamado. Health expõe `anti_replay_configured`.
- Plano gratuito: SQLite-backed é o backend DO suportado no Workers Free (documentação
  Cloudflare); limites do plano (requests/duração/storage diários) seguem aplicáveis e
  não foram exercitados — candidata **não implantada**, sem deploy nem custo nesta etapa.
- Limite residual: durabilidade comprovada só por testes Node com mock DO/SQLite
  (concorrência e reinício simulados); prova real exige deploy aprovado e teste no
  runtime Cloudflare. Store do executor Render (filesystem efêmero) segue lacuna separada;
  a autoridade de uso único passa a ser o DO do gateway.

## Conclusão
Candidata elegível para aceite técnico do VKB e revisão Cyber **como código**; não
elegível para despacho autenticado até: aceites, publicação aprovada (incl. DO SQLite),
custódia formal e fronteira externa de egress ou aceitação expressa da limitação.
NO-GO Auth live/Stage3/smoke/produção preservado.

## Correcao 7593335569 item 3 / ordem 7593412286 (2026-12-10)
- Runner canonico reutilizado verbatim (`hosted-http-gate.canonical.mjs`, blob
  93bc6104, sha256 449e2634...); `runGate`/`validateConfig` chamados pelo
  adaptador fechado `orchestrator.mjs`; executor.py aproximado removido.
- Autoridade independente: intencao Ed25519 emitida fora do executor, vinculada
  a autorizacao/missao/acao/identidade/digests/revisao SHA/prazo/audiencia
  (gateway fixado); executor/gateway so verificam com chave publica; sem
  fallback sintetico em live; handler /run-mission fail-closed fora do
  dominio custodiante.
- Uso unico duravel por autorizacao+missao+acao no DO SQLite
  (INSERT ... ON CONFLICT DO NOTHING RETURNING antes do upstream; repeticao
  com JTI novo bloqueada 409); estados consumed/completed/uncertain/reconciled;
  efeito incerto persistido, sem retry cego, reconciliacao exige correlacao
  do provedor e nao libera repeticao.
- Recibos obrigatorios verificaveis, assinados por autoridade distinta do
  executor, vinculados a intencao/revisao/metodo+query/status/contagem e
  evidencia sanitizada (hash, sem corpo Auth); ausencia/invalidade = falha.
- Regressoes executadas: equivalencia mock completa A/B distinto (fixtures
  exatos, HEAD count/Content-Range, negativas cruzadas, 403 coluna, logout
  204, refresh revogado como negativa HTTP, B nao afetada), autorizacao
  invalida/expirada/revisao divergente, recibo ausente/invalido, repeticao de
  missao com JTI novo, persistencia de efeito incerto + reconciliacao, fixture
  cruzada, concorrencia 20x, reinicio simulado, fail-closed.
- Limitacoes reais: nao implantado; DO/SQLite provado com mock fiel ao SQL,
  nao no runtime Cloudflare; chaves reais, custodiante formal, fronteira de
  egress independente e aceites VKB/Cyber/Governanca seguem pendentes;
  NO-GO operacional preservado.

## (g) Correção residual 7596897949 Frente 1 (estado atual)
- Transição/recibo confirmados no DO antes de sucesso; falha de commit, corpo ou
  assinatura após consumo classifica `uncertain` persistentemente com envelope
  assinado, sem liberar retry. Reconciliação de `consumed` órfão/`uncertain` exige
  evidência assinada por autoridade independente (mera string recusada).
- Claim vinculado à autorização durável única (missão/plano/config/revisão fixados
  na primeira ação) e ao plano completo de ações verificado em preflight.
- Recibos completos (envelope+assinatura+metadados sandbox/exec) persistidos no DO
  e exportados também em falha parcial pelo orquestrador/server.
- Binding: config_digest confrontado com configuração confiável do gateway, sessão
  JWT obrigatória vinculada à fixture, caller custodiante autenticado com
  autoridade fixa, headers allowlist, apikey confrontada, chaves de intenção/recibo
  sob autoridades distintas (executor só chaves públicas). Buffer removido do
  caminho Workers (API Web; nodejs_compat declarado).
- Descrições históricas Python/HMAC acima referem-se a revisões superadas e não
  descrevem esta revisão.

## (h) Delta residual VKB 7597349242 + Cyber 7597341141
- Transporte: metadados Cloudflare/HTTP client descartados explicitamente,
  upstream construido apenas com apikey/authorization/content-type/prefer
  aprovados e valores validados; headers de aplicacao indevidos recusados.
  Timeout (signal do runner / AbortSignal 15s no gateway) e cache no-store
  preservados nos dois saltos, efeito incerto sem retry. Recibo HEAD
  uncertain assina bytes vazios.
- Persistencia: commit com resposta DO perdida e confirmado por readback de
  estado/envelope; commit indeterminado mantem bloqueio e devolve envelope
  persistido; DO indisponivel nunca e alegado como uncertain persistido
  (x-agencia-persistence: unconfirmed). Evidencia de reconciliacao completa
  + assinatura persistidas e vinculadas a claim/run/sandbox/exec/corrrelacao.
  Recibos assinados completos com sandbox_id/exec_id/run_id obrigatorios,
  fixados no despacho e confrontados no orquestrador/schema.
- Invocacao/reserva/sessoes: server somente 127.0.0.1 com invocacao Ed25519
  vinculada a autorizacao/missao/run/sandbox/exec/digest; reserva atomica
  exclusiva da missao antes do primeiro efeito, sequencia canonica de acoes
  no DO, somente cleanup elegivel apos bloqueio, segundo run bloqueado
  inclusive com nova autorizacao sem reconciliacao + decisao canonica.
  Preflight de descritores completos metodo/path/identidade/sequencia.
  Tokens/refresh vinculados por hash a sessao observada/validada do provedor
  no dominio custodiante; residual JWT legitimo preservado.
- Regressoes: transporte/timeout/cache, HEAD hash vazio, reserva exclusiva,
  sequencia, readback, reconciliacao completa, binding sessao, server
  invocacao assinada, alem das anteriores. Limitacoes: nao implantado, DO
  com mock fiel ao SQL, gateway ainda sob conta da agencia, custodiante/
  egress independente e aceites pendentes; NO-GO operacional.

## (i) Xodó GPT — delta posterior a 20a8e49d
Base: 20a8e49d8918581614301b5dad6116d8c2bf0ea5; pareceres 7607987322/7607976006. Candidato de contingência, sem deploy. Novo schema SQLite exige ambiente novo/migração revisada antes de uso; não aplicar em runtime existente sem autorização. Estado exclusivo, binding e recibos separados; leitura/reconciliação requer chave pública independente RECONCILE_PUBLIC_KEY_JWK no gateway e DO. Regressões Node 22 com SQLite em memória e chaves fictícias: tests/final-delta-state.test.mjs e tests/orchestrator.test.mjs. Suite worker antiga usa sessões entre missões, mantida como histórico e não válida para o contrato novo; substituída para este delta pelos testes dirigidos. Não declarar PASS integrado antes da execução. Sem aceite operacional.

A suite final não foi executada no runtime Cloudflare; requer execução Node 22. A reconciliação assinada pode registrar fechamento comprovado pelo provedor de sessões relacionadas, sem realizar revogação nem repetir efeito. O esquema candidato não deve ser instalado sobre DO legado sem migração aprovada.

Regressão adicional preparada: leitura independente assinada e vinculada ao claim. CI de contingência exclusivamente sintética, restrita à branch contingency/xodo-gpt-524, sem deploy, secrets ou serviços externos do KAIZEN. Resultado de CI depende de GitHub Actions habilitado no fork; não equivale a homologação operacional.

## (j) Encerramento residual — VKB 7620663327 / Cyber 7620650313 e 7639076765
Delta restrito: evidência conclusiva assinada exige identidade/fixture/run/claim, correlação do provedor e escopo de todas as sessões relacionadas; ausência de row local não prova inexistência. AUTH_USER não-200 mantém sessão pending e claim uncertain, sem logout não verificado. Reconcile admite completed inelegível legado apenas com missão bloqueada e pendência correspondente. Contrato separa effect_at (janela original) de observed_at (observação posterior fresca); claim consumed só pode ser reconciliado após expiração e margem. Não altera janela de execução nem libera retry. Testes dirigidos integram suite existente; provas de provedor são fixtures fictícias. Permanecem gates de coletor independente pós-sandbox, migração DO autorizada, custódia e runtime Cloudflare; sem deploy.
