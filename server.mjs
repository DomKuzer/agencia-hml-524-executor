// Handler do executor custodiante (nao e so health): POST /run-mission recebe
// apenas intencoes pre-emitidas pela autoridade externa; credenciais de fixture
// vivem somente no env do dominio custodiante, nunca no corpo da requisicao.
import { createServer } from "node:http";
import { runMission } from "./orchestrator.mjs";

export function makeHandler({ env = process.env, gatewayFetch } = {}) {
  return async (req, res) => {
    const send = (status, obj) => { res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(obj)); };
    if (req.method === "GET" && req.url === "/health")
      return send(200, { status: "ok", mode: "executor-custodiante-candidato",
        custodian_domain: env.CC524_EXECUTOR_DOMAIN === "custodian", authenticated_test: false });
    if (req.method === "POST" && req.url === "/run-mission") {
      if (env.CC524_EXECUTOR_DOMAIN !== "custodian" || !env.CC524_CALLER_ID
          || req.headers["x-agencia-caller"] !== env.CC524_CALLER_ID)
        return send(403, { error: "caller_nao_autorizado" });
      let body = ""; for await (const chunk of req) body += chunk;
      let parsed; try { parsed = JSON.parse(body); } catch { return send(400, { error: "json_invalido" }); }
      if (!Array.isArray(parsed.intentions)) return send(400, { error: "intentions_obrigatorias" });
      try {
        const out = await runMission({ env, intentions: parsed.intentions,
          receiptPublicKeyJwk: env.RECEIPT_PUBLIC_KEY_JWK,
          intentionPublicKeyJwk: env.INTENTION_PUBLIC_KEY_JWK,
          callerId: env.CC524_CALLER_ID, callerSigningKeyJwk: env.CALLER_SIGNING_KEY_JWK,
          gatewayFetch });
        return send(200, { mission_id: out.mission_id, authorization_id: out.authorization_id,
          records: out.records, receipts: out.receipts, unused_intentions: out.unused_intentions });
      } catch (e) { return send(409, { error: String(e.message || e).slice(0, 128),
          mission_id: e.mission_id ?? null, authorization_id: e.authorization_id ?? null,
          records: e.records ?? [], receipts: e.receipts ?? [] }); }
    }
    return send(404, { error: "rota_invalida" });
  };
}
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop())) {
  createServer(makeHandler()).listen(process.env.PORT || 10000);
}
