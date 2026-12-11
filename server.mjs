// Entrada local fixa do executor custodiante (sem endpoint publico generico):
// escuta somente em 127.0.0.1 e exige invocacao assinada Ed25519 vinculada a
// autorizacao/missao/run/sandbox/exec e ao digest das intencoes+reserva,
// verificada ANTES de usar a chave custodiante do caller. Header textual nao
// e autenticacao. Fixture somente no env do dominio custodiante.
import { createServer } from "node:http";
import { runMission } from "./orchestrator.mjs";
import { canonicalJson, sha256Hex, verifyEd25519 } from "./authority.mjs";

export function makeHandler({ env = process.env, gatewayFetch } = {}) {
  return async (req, res) => {
    const send = (status, obj) => { res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(obj)); };
    if (req.method === "GET" && req.url === "/health")
      return send(200, { status: "ok", mode: "executor-custodiante-candidato",
        custodian_domain: env.CC524_EXECUTOR_DOMAIN === "custodian", authenticated_test: false });
    if (req.method === "POST" && req.url === "/run-mission") {
      if (env.CC524_EXECUTOR_DOMAIN !== "custodian" || !env.CC524_CALLER_ID
          || !env.INVOCATION_PUBLIC_KEY_JWK)
        return send(403, { error: "invocacao_nao_configurada" });
      let body = ""; for await (const chunk of req) body += chunk;
      let parsed; try { parsed = JSON.parse(body); } catch { return send(400, { error: "json_invalido" }); }
      if (!Array.isArray(parsed.intentions) || !parsed.reservation || !parsed.invocation)
        return send(400, { error: "invocacao_obrigatoria" });
      const inv = parsed.invocation.payload;
      const agora = Math.floor(Date.now() / 1000);
      const digest = await sha256Hex(canonicalJson(
        { intentions: parsed.intentions, reservation: parsed.reservation }));
      if (!inv || inv.caller_id !== env.CC524_CALLER_ID || inv.intentions_digest !== digest
          || !inv.authorization_id || !inv.mission_id || !inv.run_id
          || !inv.sandbox_id || !inv.exec_id
          || inv.authorization_id !== parsed.reservation.payload?.authorization_id
          || inv.mission_id !== parsed.reservation.payload?.mission_id
          || inv.run_id !== parsed.reservation.payload?.run_id
          || inv.sandbox_id !== parsed.reservation.payload?.sandbox_id
          || inv.exec_id !== parsed.reservation.payload?.exec_id
          || !Number.isInteger(inv.iat) || !Number.isInteger(inv.exp)
          || !(inv.exp > agora && inv.iat <= agora + 30 && inv.exp - inv.iat <= 900)
          || !(await verifyEd25519(env.INVOCATION_PUBLIC_KEY_JWK, inv, parsed.invocation.signature || "")))
        return send(403, { error: "invocacao_invalida" });
      try {
        const out = await runMission({ env, intentions: parsed.intentions,
          reservation: parsed.reservation,
          receiptPublicKeyJwk: env.RECEIPT_PUBLIC_KEY_JWK,
          intentionPublicKeyJwk: env.INTENTION_PUBLIC_KEY_JWK,
          callerId: env.CC524_CALLER_ID, callerSigningKeyJwk: env.CALLER_SIGNING_KEY_JWK,
          gatewayFetch });
        return send(200, { mission_id: out.mission_id, authorization_id: out.authorization_id,
          run_id: out.run_id, sandbox_id: out.sandbox_id, exec_id: out.exec_id,
          records: out.records, receipts: out.receipts, unused_intentions: out.unused_intentions });
      } catch (e) { return send(409, { error: String(e.message || e).slice(0, 128),
          mission_id: e.mission_id ?? null, authorization_id: e.authorization_id ?? null,
          run_id:e.run_id??null,sandbox_id:e.sandbox_id??null,exec_id:e.exec_id??null,
          records: e.records ?? [], receipts: e.receipts ?? [] }); }
    }
    return send(404, { error: "rota_invalida" });
  };
}
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop())) {
  createServer(makeHandler()).listen(process.env.PORT || 10000, "127.0.0.1");
}
