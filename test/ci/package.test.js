'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const test = require('node:test');

const ROOT = join(__dirname, '..', '..');
const CORE = join(ROOT, 'packages', 'core');
const PARTS = ['enforce', 'learn', 'owner'];

/**
 * Pack hubvik the way the release does, and unpack it as an installed package.
 * @param {import('node:test').TestContext} t
 * @returns {string} the folder of an app that has hubvik installed
 */
function install(t) {
  const app = mkdtempSync(join(tmpdir(), 'hubvik-one-'));
  t.after(() => rmSync(app, { recursive: true, force: true }));
  execFileSync('npm', ['pack', '--silent', '--pack-destination', app], { cwd: CORE });
  const [tarball] = readdirSync(app).filter((name) => name.endsWith('.tgz'));
  const target = join(app, 'node_modules', 'hubvik');
  mkdirSync(target, { recursive: true });
  execFileSync('tar', ['-xzf', join(app, tarball), '-C', target, '--strip-components=1']);
  return app;
}

/**
 * @param {string} app
 * @param {string[]} args
 * @returns {string}
 */
function node(app, args) {
  const result = spawnSync(process.execPath, args, { cwd: app, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

test('one install of hubvik has every part, for require and for import', (t) => {
  const app = install(t);
  const pkg = JSON.parse(readFileSync(join(app, 'node_modules/hubvik/package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(Object.keys(pkg.exports), [
    '.',
    ...PARTS.map((part) => `./${part}`),
    './package.json',
  ]);

  const names = `[createEngine, createEnforcer, createLearner, createOwner].map((f) => typeof f)`;
  const cjs = `const { createEngine } = require('hubvik');
    const { createEnforcer } = require('hubvik/enforce');
    const { createLearner } = require('hubvik/learn');
    const { createOwner } = require('hubvik/owner');
    process.stdout.write(${names}.join());`;
  assert.equal(node(app, ['-e', cjs]), 'function,function,function,function');
  const esm = `import { createEngine } from 'hubvik';
    import { createEnforcer } from 'hubvik/enforce';
    import { createLearner } from 'hubvik/learn';
    import { createOwner } from 'hubvik/owner';
    process.stdout.write(${names}.join());`;
  assert.equal(
    node(app, ['--input-type=module', '-e', esm]),
    'function,function,function,function',
  );
});

test('loading hubvik alone does not load the parts, so it still only reports', (t) => {
  const app = install(t);
  const script = `require('hubvik');
    const loaded = Object.keys(require.cache).map((file) => file.split(/[\\\\/]hubvik[\\\\/]/).pop());
    process.stdout.write(JSON.stringify(loaded));`;
  const loaded = JSON.parse(node(app, ['-e', script]));
  assert.ok(loaded.length > 100);
  for (const file of loaded) assert.doesNotMatch(file, /^(enforce|learn|owner)[\\/]/);
});

test('the packed parts are the files from the root folders', (t) => {
  const app = install(t);
  for (const part of PARTS) {
    const source = join(ROOT, part, 'src');
    const packed = join(app, 'node_modules', 'hubvik', part);
    assert.deepEqual(readdirSync(packed).sort(), readdirSync(source).sort());
    for (const name of readdirSync(source))
      assert.equal(
        readFileSync(join(packed, name), 'utf8'),
        readFileSync(join(source, name), 'utf8'),
      );
  }
  assert.equal(
    readFileSync(join(app, 'node_modules/hubvik/README.md'), 'utf8'),
    readFileSync(join(ROOT, 'README.md'), 'utf8'),
  );
});

test('an installed enforcer starts in practice mode and changes nothing', (t) => {
  const app = install(t);
  const script = `const { createEnforcer } = require('hubvik/enforce');
    let runs = 0;
    const enforcer = createEnforcer({ onNotify() {}, run: async () => { runs += 1; } });
    enforcer.start().then(() => {
      enforcer.consider({ id: 'a1', detector: 'horizontal-scan', severity: 'high',
        device: 'aa:bb:cc:dd:ee:01', ts: Date.now(), actual: 'x' });
      return enforcer.settled();
    }).then(() => process.stdout.write(JSON.stringify([enforcer.status().dryRun, runs, enforcer.active().length])));`;
  assert.equal(node(app, ['-e', script]), '[true,0,1]');
});

test('the examples in the README run, and all of them parse', (t) => {
  const app = install(t);
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
  const blocks = [...readme.matchAll(/```js\n([\s\S]*?)```/g)].map((match) => match[1]);
  assert.equal(blocks.length, 4);
  blocks.forEach((code, index) => {
    writeFileSync(join(app, `${index}.js`), code);
    node(app, ['--check', `${index}.js`]);
  });
  const spawned = spawnSync(process.execPath, ['0.js'], { cwd: app, encoding: 'utf8' });
  assert.equal(spawned.status, 0, spawned.stderr);
  assert.match(spawned.stdout + spawned.stderr, /new-destination on camera, saw stranger\.example/);
  const practice = node(app, ['1.js']);
  assert.match(practice, /scanning/);
});
