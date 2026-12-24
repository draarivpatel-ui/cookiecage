import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');

for (const [kind, api] of [['esm', esm], ['cjs', cjs]]) {
  test('a short text repeated to 32 bytes is a weak key (' + kind + ')', () => {
    for (const secret of ['0123456789abcdef'.repeat(2), 'abcdefgh'.repeat(4), 'my-secret-'.repeat(4), 'keyboard cat '.repeat(3).trim()]) {
      assert.throws(() => api.signCookieValue('sid', 'v', secret), { code: api.CODE.WEAK_KEY }, secret);
    }
  });

  test('documentation secrets are placeholders (' + kind + ')', () => {
    for (const secret of ['your_cookie_secret_here_0123456789', 'your-session-secret-goes-in-here-ok', 'my-secret-key-for-signing-cookies-1']) {
      assert.throws(() => api.signCookieValue('sid', 'v', secret), { code: api.CODE.WEAK_KEY }, secret);
    }
  });

  test('random secrets still sign (' + kind + ')', () => {
    api.signCookieValue('sid', 'v', '9f1c7be2a4d03586e1b7c94f20ad6358');
    api.signCookieValue('sid', 'v', Buffer.from('9f1c7be2a4d03586e1b7c94f20ad63589f1c7be2a4d03586e1b7c94f20ad6359', 'hex'));
  });
}
