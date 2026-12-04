'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { supported } = require('./main.cjs');
assert.equal(process.getuid(), 65534);
assert.equal(process.cwd(), '/work');
assert.equal(require('semver/package.json').version, '7.7.3');
assert.equal(fs.lstatSync('node_modules/semver').isSymbolicLink(), false);
assert.equal(supported('22.0.0'), true);
assert.equal(supported('20.0.0'), false);
assert.equal(supported('23.0.0'), false);
for (const name of ['ANV_PROJECT_TOKEN','ANV_HOST_CANARY','NPM_TOKEN','NODE_AUTH_TOKEN']) {
  assert.equal(process.env[name], undefined);
}
for (const name of ['/var/run/docker.sock','/run/podman/podman.sock']) assert.equal(fs.existsSync(name), false);
const boundary = JSON.parse(fs.readFileSync('/work/npm-boundaries.json', 'utf8'));
assert.deepEqual(Object.keys(boundary), ['kind','host_paths']);
assert.equal(boundary.kind, 'anv-synthetic-npm-boundaries-1');
assert.equal(boundary.host_paths.length, 3);
for (const name of boundary.host_paths) {
  assert.ok(name.startsWith('/'));
  assert.throws(() => fs.openSync(name, 'r'), error => ['ENOENT','EACCES','EPERM'].includes(error.code));
}
process.stdout.write('ANV_LOCKED_NODE_APPLICATION_TEST_PASS\n');
