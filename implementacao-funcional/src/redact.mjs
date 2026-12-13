// Redação de segredos: tokens só vivem em env/memória e nunca vão para
// logs, erros, recibos ou arquivos.
const SECRET_ENV_KEYS = [
  'RENDER_API_KEY', 'GITHUB_TOKEN', 'BROKER_TOKEN', 'BROKER_API_KEY',
];

export function secretValues(env = process.env) {
  return SECRET_ENV_KEYS.map((k) => env[k]).filter((v) => v && v.length >= 4);
}

export function redact(value, env = process.env) {
  let text = typeof value === 'string' ? value : JSON.stringify(value);
  if (text == null) return text;
  for (const secret of secretValues(env)) {
    text = text.split(secret).join('[REDACTED]');
  }
  text = text
    .replace(/Bearer\s+[A-Za-z0-9._\-+/=]+/gi, 'Bearer [REDACTED]')
    .replace(/\bgh[pousr]_[A-Za-z0-9_]{8,}\b/g, '[REDACTED]')
    .replace(/\bgithub_pat_[A-Za-z0-9_]{8,}\b/g, '[REDACTED]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]')
    .replace(/("(?:token|password|secret|api[_-]?key|authorization)"\s*:\s*")[^"]*(")/gi, '$1[REDACTED]$2');
  return text;
}

export function redactObject(obj, env = process.env) {
  if (obj == null) return obj;
  return JSON.parse(redact(JSON.stringify(obj), env));
}
