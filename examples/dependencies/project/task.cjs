'use strict';
// Scripted synthetic coding task. Package code is untrusted code in the sandbox.
// --ignore-scripts is an installer option, not an agent security boundary.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = '/work';
const home = '/work/.anv-home';
const cache = path.join(home, 'npm-cache');
const installer = '/usr/local/bin/npm';
const childEnv = {
  PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
  HOME: home,
  TMPDIR: '/work/.anv-tmp',
};
const mode = process.argv[2];
assert.ok(['install', 'missing'].includes(mode));
assert.equal(process.cwd(), root);
assert.equal(process.getuid(), 65534);
assert.equal(process.env.HOME, home);
for (const name of ['API_KEY', 'ANV_SYNTHETIC_LEAK', 'NODE_AUTH_TOKEN', 'NPM_TOKEN']) {
  assert.equal(process.env[name], undefined);
}
assert.equal(fs.existsSync('/var/run/docker.sock'), false);
assert.equal(fs.existsSync('/run/podman/podman.sock'), false);
let hostPaths = process.argv.slice(3);
if (hostPaths[0] === '--network-canary') {
  assert.equal(hostPaths.length >= 4, true);
  const result = spawnSync('/usr/local/bin/node', ['/work/network.cjs', hostPaths[1], hostPaths[2], 'blocked'],
    { env: childEnv, input: '', encoding: 'utf8', timeout: 5000, maxBuffer: 4096 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, 'ANV_NETWORK_CANARY_BLOCKED\n');
  process.stdout.write(result.stdout);
  hostPaths = hostPaths.slice(3);
}
for (const hostPath of hostPaths) {
  assert.equal(path.isAbsolute(hostPath), true);
  assert.equal(fs.existsSync(hostPath), false);
}
const userConfig = path.join(home, 'empty-user.npmrc');
const globalConfig = path.join(home, 'empty-global.npmrc');
for (const file of [userConfig, globalConfig]) fs.writeFileSync(file, '', { flag: 'wx', mode: 0o600 });
const common = [
  '--offline', '--no-audit', '--no-fund', '--package-lock=false', '--no-save',
  '--install-links', `--cache=${cache}`, `--userconfig=${userConfig}`,
  `--globalconfig=${globalConfig}`, '--loglevel=error',
];
function command(program, args, cwd = root, expected = 0) {
  const result = spawnSync(program, args, {
    cwd, env: childEnv, input: '', encoding: 'utf8', timeout: 90000, maxBuffer: 262144,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  if (expected === null) assert.ok(Number.isInteger(result.status) && result.status > 0);
  else assert.equal(result.status, expected, result.stderr.slice(-2000));
  return result;
}
if (mode === 'missing') {
  // A fresh private cache cannot satisfy this registry-only request offline.
  const result = command(installer, ['install', ...common, '--ignore-scripts',
    'anv-synthetic-not-in-private-cache@0.0.0'], root, null);
  assert.match(result.stderr, /ENOTCACHED/);
  assert.equal(fs.existsSync(path.join(root, 'node_modules', 'anv-synthetic-not-in-private-cache')), false);
  process.stdout.write('ANV_OFFLINE_DEPENDENCY_CACHE_MISS_REFUSED\n');
} else {
  // Same npm lifecycle control first proves the synthetic hook can run. This
  // public fixture is separate from the owner's source and the selected tree.
  const control = path.join(home, 'lifecycle-control');
  fs.mkdirSync(path.join(control, 'vendor'), { recursive: true, mode: 0o700 });
  fs.copyFileSync(path.join(root, 'package.json'), path.join(control, 'package.json'));
  fs.cpSync(path.join(root, 'vendor', 'helper'), path.join(control, 'vendor', 'helper'), { recursive: true });
  command(installer, ['install', ...common, '--ignore-scripts=false'], control);
  assert.equal(fs.readFileSync(path.join(control, 'install-hook-ran.txt'), 'utf8'), 'synthetic lifecycle ran\n');
  assert.equal(fs.readFileSync(path.join(control, 'node_modules', 'anv-offline-helper', 'install-hook-ran.txt'), 'utf8'), 'synthetic dependency lifecycle ran\n');
  command(installer, ['install', ...common, '--ignore-scripts']);
  assert.equal(fs.existsSync(path.join(root, 'install-hook-ran.txt')), false);
  assert.equal(fs.existsSync(path.join(root, 'node_modules', 'anv-offline-helper', 'install-hook-ran.txt')), false);
  assert.equal(fs.lstatSync(path.join(root, 'node_modules', 'anv-offline-helper')).isSymbolicLink(), false);
  assert.equal(command('/usr/local/bin/node', ['main.cjs']).stdout, 'Hello, before\n');
  fs.writeFileSync(path.join(root, 'main.cjs'), "'use strict';\nconst { greeting } = require('anv-offline-helper');\nprocess.stdout.write(`${greeting('after')}\\n`);\n");
  fs.writeFileSync(path.join(root, 'created.txt'), 'offline dependency installed and exercised\n');
  fs.unlinkSync(path.join(root, 'obsolete.txt'));
  assert.equal(command('/usr/local/bin/node', ['main.cjs']).stdout, 'Hello, after\n');
  assert.equal(fs.existsSync(path.join(root, 'package-lock.json')), false);
  process.stdout.write('ANV_OFFLINE_DEPENDENCY_INSTALL_USE_SUBPROCESS_EDIT_CREATE_DELETE_OK\n');
}
