import { redact } from './redact.mjs';

// Cliente HTTP mínimo (fetch nativo Node >=18). Registra cada chamada
// (método/URL/body redigido) para o plano dry-run e para o recibo.
export class HttpClient {
  constructor({ env = process.env, timeoutMs = 30000 } = {}) {
    this.env = env;
    this.timeoutMs = timeoutMs;
    this.calls = [];
  }

  async request(method, url, { token = '', body = undefined, headers = {}, timeoutMs } = {}) {
    const record = { method, url, body: body === undefined ? undefined : JSON.parse(redact(JSON.stringify(body), this.env)) };
    this.calls.push(record);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs || this.timeoutMs);
    try {
      const res = await fetch(url, {
        method,
        signal: controller.signal,
        headers: {
          Accept: 'application/json',
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let data = null;
      if (text) { try { data = JSON.parse(text); } catch { data = text; } }
      record.status = res.status;
      if (!res.ok) {
        const err = new Error(redact(`HTTP ${res.status} ${method} ${url}: ${typeof data === 'string' ? data : JSON.stringify(data)}`, this.env));
        err.status = res.status;
        err.data = data;
        throw err;
      }
      return { status: res.status, data };
    } catch (err) {
      if (err.name === 'AbortError') {
        throw new Error(`Timeout ${method} ${url}`);
      }
      const wrapped = new Error(redact(err.message, this.env));
      if (err.status) wrapped.status = err.status;
      if (err.data !== undefined) wrapped.data = err.data;
      throw wrapped;
    } finally {
      clearTimeout(timer);
    }
  }

  get(url, opts) { return this.request('GET', url, opts); }
  post(url, opts) { return this.request('POST', url, opts); }
  patch(url, opts) { return this.request('PATCH', url, opts); }
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
