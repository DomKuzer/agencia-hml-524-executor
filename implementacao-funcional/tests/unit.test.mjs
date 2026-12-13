import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createVerify } from 'node:crypto';
import { mintAppJwt, parseGitHubRepoUrl } from '../src/github.mjs';
import { redact } from '../src/redact.mjs';
import { assertNoSecretsInConfig } from '../src/config.mjs';

test('mintAppJwt: JWT RS256 válido para o GitHub App', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const jwt = mintAppJwt({ appId: '12345', privateKeyPem: pem, nowSeconds: 1700000000 });
  const [header, payload, signature] = jwt.split('.');
  assert.equal(JSON.parse(Buffer.from(header, 'base64url')).alg, 'RS256');
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  assert.equal(claims.iss, '12345');
  assert.ok(claims.exp > claims.iat && claims.exp - claims.iat <= 600);
  const verifier = createVerify('RSA-SHA256');
  verifier.update(`${header}.${payload}`);
  assert.ok(verifier.verify(publicKey, Buffer.from(signature, 'base64url')));
});

test('redact: tokens de env e padrões conhecidos nunca vazam', () => {
  const env = { RENDER_API_KEY: 'render-secret-xyz', GITHUB_TOKEN: 'ghs_abcdefghijklmnop' };
  const out = redact('key=render-secret-xyz auth=Bearer ghs_abcdefghijklmnop pat=github_pat_1234567890abcdef', env);
  assert.ok(!out.includes('render-secret-xyz'));
  assert.ok(!out.includes('ghs_abcdefghijklmnop'));
  assert.ok(!out.includes('github_pat_1234567890abcdef'));
});

test('config com segredo é recusada; exemplo limpo passa', () => {
  assert.throws(() => assertNoSecretsInConfig({ services: [{ name: 'x', apiKey: 'abc' }] }), /CONFIG_SECRET_FORBIDDEN/);
  assert.doesNotThrow(() => assertNoSecretsInConfig({ services: [{ name: 'x', id: '', repo: '' }] }));
});

test('parseGitHubRepoUrl', () => {
  assert.deepEqual(parseGitHubRepoUrl('https://github.com/kaizen-OS/kaizen-prisma.git'), { owner: 'kaizen-OS', repo: 'kaizen-prisma' });
  assert.equal(parseGitHubRepoUrl('https://example.com/a/b'), null);
});
