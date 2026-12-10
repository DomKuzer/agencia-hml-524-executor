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
