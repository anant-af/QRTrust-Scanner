'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const run = (input) => spawnSync(process.execPath, ['-e', `
  const { makePrompter } = require(${JSON.stringify(path.join(__dirname, '..', 'scripts', 'lib', 'prompt'))});
  (async () => { const p = makePrompter(); const a = await p.ask('A:'); const b = await p.ask('B:'); const c = await p.ask('C:'); p.close(); console.log('\\n' + JSON.stringify([a, b, c])); })();
`], { input, encoding: 'utf8', timeout: 8000 });

test('prompt: several prompts work with piped stdin (previously the 2nd hung and the script exited 0)', () => {
  const r = run('secret123\nsecret123\nthird\n');
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.stdout.trim().split('\n').pop()), ['secret123', 'secret123', 'third']);
});

test('prompt: EOF yields null instead of hanging', () => {
  const r = run('only-one\n');
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.stdout.trim().split('\n').pop()), ['only-one', null, null]);
});

test('prompt: CRLF input from Windows pipes is handled', () => {
  const r = run('pw-one\r\npw-two\r\n');
  assert.deepEqual(JSON.parse(r.stdout.trim().split('\n').pop()).slice(0, 2), ['pw-one', 'pw-two']);
});

test('createAdmin: no password is ever printed and the old readSecret is gone', () => {
  const src = require('node:fs').readFileSync(path.join(__dirname, '..', 'scripts', 'createAdmin.js'), 'utf8');
  assert.ok(!/readSecret/.test(src));
  assert.ok(!/console\.\w+\([^)]*(\$\{[^}]*\b(password|confirmPassword)\b|,\s*(password|confirmPassword)\b)/.test(src), 'plaintext password variables are never logged');
});
