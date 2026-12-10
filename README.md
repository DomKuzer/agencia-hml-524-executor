# Candidato operacional #524 (local, nao publicado)

Correcao integral do item 3 do VKB 7593335569 e residuais 7596897949 Frente 1.
Sem deploy, sem credenciais reais, sem sandbox, sem custo, sem teste autenticado.

- `hosted-http-gate.canonical.mjs`: runner canonico VERBATIM (blob
  93bc6104404c4416104018da87cb2be2baad2abc, commit 0f6a37dc, sha256 do arquivo
  449e2634b3525d2cf508d9e08bbb844f49cbdab23a9cd2c4b59e3dadb2ee0a55).
- `orchestrator.mjs`: adaptador fechado minimo que chama `runGate`/`validateConfig`
  canonicos; transporte so para o BASE HML via gateway fixado; intencoes
  pre-emitidas por autoridade externa (executor nao assina nem gera JTI);
  recibo obrigatorio verificado por chave publica de autoridade distinta.
- `authority.mjs`: schema/validacao Ed25519 de intencao e recibo, digests.
- `cloudflare/worker.js`: gateway custodiante; verifica intencao com chave
  publica, uso unico duravel por autorizacao+missao+acao no Durable Object
  SQLite (INSERT ... ON CONFLICT DO NOTHING RETURNING, estados
  consumed/completed/uncertain/reconciled, fail-closed antes do upstream),
  recibo obrigatorio assinado no dominio custodiante, sem corpo Auth em recibo.
- `server.mjs`: handler /health + POST /run-mission (so intencoes; fixture
  somente no env custodiante). Fora do dominio custodiante, falha fechado.
- executor.py aproximado removido (legado nao operacional).

Testes: `node tests/orchestrator.test.mjs` e `node cloudflare/worker.test.mjs`
(upstream ficticio, zero rede real). Ver RECIBO-QUALIFICACAO.md.

Delta residual VKB 7597349242 + Cyber 7597341141: headers de transporte
Cloudflare descartados explicitamente e upstream construido so com campos de
aplicacao aprovados; timeout/no-store preservados; recibo HEAD uncertain
assina bytes vazios; reserva exclusiva atomica missao/autorizacao/run/
sandbox/exec antes do primeiro efeito com sequencia canonica no DO (so
cleanup elegivel apos bloqueio); segundo run bloqueado inclusive com nova
autorizacao; readback de transicao quando resposta do DO se perde, sem alegar
persistencia nao confirmada; evidencia de reconciliacao completa+assinatura
persistida vinculada ao claim/run; sandbox_id/exec_id/run_id obrigatorios em
intencao/reserva/recibo e confrontados; server local 127.0.0.1 com invocacao
assinada vinculada (header textual nao autentica); sessoes A/B vinculadas por
hash de token/refresh observados do provedor no dominio custodiante (decode
nao e autenticacao; residual JWT pos-logout legitimo preservado).
