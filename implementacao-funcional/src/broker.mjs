import { assertAutomationIdentity } from './identity.mjs';
import { appendReceipt } from './receipt.mjs';

// Broker de custódia: endpoint é do custodiante (BROKER_*_URL).
// Sem endpoint configurado, reporta ausência — nunca inventa.
// Ordem inviolável: substituto verificado (health OK) ANTES de revogar.
export async function brokerHealth(cfg, http, urlOverride) {
  const url = urlOverride || cfg.brokerHealthUrl;
  if (!url) return { configured: false, ok: false, note: 'BROKER_HEALTH_URL ausente: custódia não verificável por esta ferramenta.' };
  try {
    const { status, data } = await http.get(url, { token: cfg.brokerToken || undefined, timeoutMs: 10000 });
    const ok = status >= 200 && status < 300 && (data == null || typeof data !== 'object' || data.ok !== false);
    return { configured: true, url, status, ok, data: typeof data === 'object' ? data : undefined };
  } catch (err) {
    return { configured: true, url, ok: false, error: err.message };
  }
}

export async function runBroker({ cfg, http, env, rotate = false, revoke = false, live = false, confirm = '', receiptPath }) {
  assertAutomationIdentity(cfg);
  const out = { command: 'broker', mode: live ? 'live' : 'dry-run', steps: [] };

  const health = await brokerHealth(cfg, http);
  out.health = health;
  out.steps.push({ step: 'health', ok: health.ok, configured: health.configured });

  if (!rotate && !revoke) {
    out.note = health.configured
      ? 'Custódia verificada via BROKER_HEALTH_URL (somente leitura).'
      : 'BROKER_HEALTH_URL/BROKER_ROTATE_URL ausentes: nada a verificar; custodiante precisa fornecer o endpoint.';
    return out;
  }

  // Escrita exige --live + confirmação digitada "broker".
  if (!live) {
    out.plan = [];
    if (rotate) out.plan.push({ method: 'POST', url: cfg.brokerRotateUrl || '(BROKER_ROTATE_URL ausente)', body: { action: 'rotate' } });
    if (revoke) out.plan.push({ method: 'POST', url: cfg.brokerRevokeUrl || '(BROKER_REVOKE_URL ausente)', body: { action: 'revoke' } });
    out.note = 'dry-run: nenhuma escrita executada. Use --live --confirm broker para executar.';
    return out;
  }
  if (confirm !== 'broker') {
    throw new Error('CONFIRMATION_REQUIRED: broker --live exige --confirm broker (confirmação digitada).');
  }

  let substituteVerified = false;
  let substituteHealth = null;

  if (rotate) {
    if (!cfg.brokerRotateUrl) throw new Error('BROKER_ROTATE_URL ausente: rotação impossível sem endpoint do custodiante.');
    const { data } = await http.post(cfg.brokerRotateUrl, {
      token: cfg.brokerToken || undefined,
      body: { action: 'rotate' },
    });
    out.steps.push({ step: 'rotate', ok: true });
    out.rotation = { rotated: data?.rotated ?? true };
    // Verificar o substituto ANTES de qualquer revogação.
    const newHealthUrl = data?.newHealthUrl || cfg.brokerNewHealthUrl || cfg.brokerHealthUrl;
    substituteHealth = await brokerHealth(cfg, http, newHealthUrl);
    substituteVerified = substituteHealth.ok;
    out.steps.push({ step: 'verify-substitute', ok: substituteVerified, url: newHealthUrl || null });
    if (!substituteVerified) {
      out.note = 'STOP: substituto NÃO verificado (health falhou). Revogação proibida; credencial antiga permanece.';
      appendReceipt(receiptPath, { command: 'broker', action: 'rotate', result: 'substitute-unverified', steps: out.steps }, env);
      return out;
    }
  }

  if (revoke) {
    // Revogação só com substituto verificado nesta execução (rotação) ou
    // health do novo endpoint OK agora. Sem isso: EARLY_REVOCATION.
    if (!substituteVerified) {
      const newHealthUrl = cfg.brokerNewHealthUrl;
      if (newHealthUrl) {
        substituteHealth = await brokerHealth(cfg, http, newHealthUrl);
        substituteVerified = substituteHealth.ok;
        out.steps.push({ step: 'verify-substitute', ok: substituteVerified, url: newHealthUrl });
      }
    }
    if (!substituteVerified) {
      throw new Error('EARLY_REVOCATION: revogação recusada sem substituto verificado (health OK do novo). Rotacione e verifique primeiro.');
    }
    if (!cfg.brokerRevokeUrl) throw new Error('BROKER_REVOKE_URL ausente: revogação impossível sem endpoint do custodiante.');
    await http.post(cfg.brokerRevokeUrl, {
      token: cfg.brokerToken || undefined,
      body: { action: 'revoke' },
    });
    out.steps.push({ step: 'revoke', ok: true });
  }

  out.substituteVerified = substituteVerified;
  appendReceipt(receiptPath, {
    command: 'broker',
    action: [rotate && 'rotate', revoke && 'revoke'].filter(Boolean).join('+'),
    result: 'ok', substituteVerified, steps: out.steps,
  }, env);
  return out;
}
